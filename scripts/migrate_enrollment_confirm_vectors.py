"""Move the frozen corpora to the new enrollment.confirm definition hash. Public TEST keys only.

The words a person reads live inside the hashed definition, so new words move its
sha256, and every signed request that names it, with everything derived from those
requests: nonces, digests, WebAuthn assertions, receipts, their commitments, the
evidence that commits to them and the issuer signatures over it.

Three credential keys in these corpora were generated at random and never kept
(tests/receipts.py fixture() before this change). A signature from them cannot be
remade, so each is replaced by a derived test key, recorded in LOST_KEYS and in
vectors/README.md. Protocol ruled this (aweb-protocol-expert-coordination, PR B).

Nothing else may change. The script rewrites to a fixed point: it recomputes what is
derived, and re-signs an envelope only after verifying its old signature with a known
test key. Then it writes vectors/migrations/enrollment-confirm-v1.json, the old value
of every leaf it changed and the sha256 of each original file, which
tests/test_vector_migration.py uses to prove the change is exactly that.

Every signature it makes is deterministic (Ed25519, and RFC 6979 ECDSA), so copies of one
receipt stay identical and the same input files always give the same output.

Run once: python scripts/migrate_enrollment_confirm_vectors.py
"""

import base64
import hashlib
import hmac
import json
import sys
from pathlib import Path

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey

root = Path(__file__).resolve().parents[1]
vectors = root / "vectors"
record = vectors / "migrations" / "enrollment-confirm-v1.json"
S = json.loads((root / "src/approval_service/data/format-v1.json").read_text())
DOMAINS = [v.encode() for v in S["x-domains"].values()]
REQUEST = S["x-domains"]["request"].encode()
NONCE = S["x-domains"]["nonce"].encode()

# The lost keys, by the first six bytes of their public x coordinate, and the
# derive_private_key number that replaces each one.
LOST_KEYS = {"2cf63ca3688d": 23, "b0f75f202bbf": 29, "480f4d874c81": 31}
# The P-256 credential keys the generators derived, kept as they are.
KEPT_KEYS = (13, 17, 19)
# Every Ed25519 test key the generators use is a repeated seed byte.
ED_SEEDS = range(1, 33)
# The enforcer and issuer nonce secrets in the generators.
SECRETS = [
    b"enforcer-test-secret-not-a-production-key",
    b"enforcer-only-secret-32-bytes-long",
    b"issuer-owned-lifecycle-test-secret",
    b"other-secret",
    b"wrong-enforcer-secret",
    b"wrong-secret",
]


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        return None
    return data if b64(data) == text else None


def canon(value):
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode()


def definition_hash(identifier, schema):
    return hashlib.sha256(canon(schema["x-act-definitions"][identifier])).hexdigest()


def cose_x(key_text):
    data = unb64(key_text)
    try:
        cose = cbor2.loads(data) if data else None
    except (ValueError, cbor2.CBORDecodeError):
        return None
    return cose.get(-2) if isinstance(cose, dict) and cose.get(3) == -7 else None


def cose_of(private):
    n = private.public_key().public_numbers()
    return b64(
        cbor2.dumps(
            {
                1: 2,
                3: -7,
                -1: 1,
                -2: n.x.to_bytes(32, "big"),
                -3: n.y.to_bytes(32, "big"),
            }
        )
    )


class Migration:
    def __init__(self, old_hash, new_hash):
        # Whole-string replacements, grown as derived values are recomputed.
        self.swap = {old_hash: new_hash}
        self.ed = [SigningKey(bytes([n]) * 32) for n in ED_SEEDS]
        self.p256 = {}  # old public x -> private key that signs from now on
        for n in KEPT_KEYS:
            private = ec.derive_private_key(n, ec.SECP256R1())
            self.p256[private.public_key().public_numbers().x.to_bytes(32, "big")] = (
                private
            )
        self.old_p256 = {}  # old public x -> old public key, to verify old assertions
        self.changed = False
        self.unsigned = []  # changed but never validly signed: negative cases

    def lost_key(self, key_text):
        x = cose_x(key_text)
        if x is None or x[:6].hex() not in LOST_KEYS:
            return None
        private = ec.derive_private_key(LOST_KEYS[x[:6].hex()], ec.SECP256R1())
        self.p256[x] = private
        data = cbor2.loads(unb64(key_text))
        self.old_p256[x] = ec.EllipticCurvePublicNumbers(
            int.from_bytes(data[-2], "big"),
            int.from_bytes(data[-3], "big"),
            ec.SECP256R1(),
        ).public_key()
        return cose_of(private)

    def learn(self, old, new):
        """Every derived form an old value may appear as elsewhere: digests and commitments."""
        if old == new:
            return
        self.changed = True
        pairs = []
        if isinstance(old, bytes):
            for d in DOMAINS + [b""]:
                pairs.append(
                    (hashlib.sha256(d + old).digest(), hashlib.sha256(d + new).digest())
                )
        else:
            for d in DOMAINS + [b""]:
                pairs.append(
                    (
                        hashlib.sha256(d + canon(old)).digest(),
                        hashlib.sha256(d + canon(new)).digest(),
                    )
                )
        for a, b in pairs:
            self.swap[a.hex()] = b.hex()
            self.swap["sha256:" + a.hex()] = "sha256:" + b.hex()
            self.swap[b64(a)] = b64(b)

    def string(self, text):
        if text in self.swap:
            return self.swap[text]
        if text.startswith("Awsign "):
            # A requester's HTTP authorization: its packet, in base64, behind the scheme.
            return "Awsign " + self.string(text[7:])
        new_key = self.lost_key(text)
        if new_key is not None:
            return new_key
        data = unb64(text) if len(text) >= 16 else None
        if data is None:
            return text
        # A base64 field holding canonical JSON, possibly behind a domain prefix.
        prefix = next((d for d in DOMAINS if data.startswith(d)), b"")
        try:
            inner = json.loads(data[len(prefix) :])
        except (ValueError, UnicodeDecodeError):
            return text
        if not isinstance(inner, (dict, list)) or canon(inner) != data[len(prefix) :]:
            return text
        new_inner = self.value(inner)
        new_data = prefix + canon(new_inner)
        self.learn(data, new_data)
        return b64(new_data)

    def value(self, x):
        if isinstance(x, str):
            return self.string(x)
        if isinstance(x, list):
            return [self.value(v) for v in x]
        if not isinstance(x, dict):
            return x
        new = {k: self.value(v) for k, v in x.items()}
        new = self.request(x, new)
        new = self.assertion(x, new)
        new = self.envelope(x, new)
        if canon(x) != canon(new):
            self.learn(x, new)
        return new

    def request(self, old, new):
        """A request's nonce is an HMAC over the request: recompute it with the secret that made it."""
        nonce = old.get("nonce")
        if not (
            isinstance(nonce, dict)
            and set(nonce) == {"kid", "value"}
            and "definition" in old
        ):
            return new
        if canon({**old, "nonce": {}}) == canon({**new, "nonce": {}}):
            return new
        core = {**old, "nonce": {"kid": nonce["kid"], "value": ""}}
        for secret in SECRETS:
            if (
                b64(hmac.digest(secret, NONCE + canon(core), "sha256"))
                == nonce["value"]
            ):
                fresh = {**new, "nonce": {"kid": nonce["kid"], "value": ""}}
                value = b64(hmac.digest(secret, NONCE + canon(fresh), "sha256"))
                return {**new, "nonce": {"kid": nonce["kid"], "value": value}}
        # A request changed after its nonce was made, on purpose: it keeps that nonce.
        self.unsigned.append("nonce")
        return new

    def assertion(self, old, new):
        """A WebAuthn assertion signs its authenticator data and client data; re-sign what changed."""
        if set(old) != {"id", "client_data_json", "authenticator_data", "signature"}:
            return new
        parts = [
            unb64(x[k]) if isinstance(x[k], str) else None
            for x in (old, new)
            for k in ("authenticator_data", "client_data_json", "signature")
        ]
        if None in parts:
            return new  # a malformed assertion, a case of its own
        signed = (
            unb64(old["authenticator_data"])
            + hashlib.sha256(unb64(old["client_data_json"])).digest()
        )
        resigned = (
            unb64(new["authenticator_data"])
            + hashlib.sha256(unb64(new["client_data_json"])).digest()
        )
        for x, private in self.p256.items():
            # The old key, or on a later pass the key that re-signed it.
            for public in [
                k for k in (self.old_p256.get(x), private.public_key()) if k is not None
            ]:
                try:
                    public.verify(
                        unb64(old["signature"]), signed, ec.ECDSA(hashes.SHA256())
                    )
                except InvalidSignature:
                    continue
                # Unchanged, and made by a key that is kept: nothing to do.
                if old == new and public is not self.old_p256.get(x):
                    return new
                return {
                    **new,
                    "signature": b64(
                        private.sign(
                            resigned,
                            ec.ECDSA(hashes.SHA256(), deterministic_signing=True),
                        )
                    ),
                }
        # A deliberately broken assertion stays broken: the case is about that.
        if old != new:
            self.unsigned.append("assertion")
        return new

    def envelope(self, old, new):
        """{body, signature} signed by a test Ed25519 key over a domain and the canonical body."""
        if not (isinstance(old.get("signature"), str) and len(old) == 2):
            return new
        (name,) = set(old) - {"signature"}
        if canon(old[name]) == canon(new[name]):
            return new
        signature = unb64(old["signature"])
        for key in self.ed:
            for d in DOMAINS + [b""]:
                try:
                    key.verify_key.verify(d + canon(old[name]), signature)
                except BadSignatureError:
                    continue
                return {
                    name: new[name],
                    "signature": b64(key.sign(d + canon(new[name])).signature),
                }
        # A deliberately tampered envelope keeps its signature, which still fails.
        self.unsigned.append(name)
        return new


def diff(old, new, path, out):
    if isinstance(old, dict) and isinstance(new, dict):
        assert old.keys() == new.keys(), path
        for k in old:
            diff(old[k], new[k], path + [k], out)
    elif isinstance(old, list) and isinstance(new, list):
        assert len(old) == len(new), path
        for i, (a, b) in enumerate(zip(old, new, strict=True)):
            diff(a, b, path + [i], out)
    elif old != new:
        out.append({"path": path, "old": old})


def main():
    if record.exists():
        raise SystemExit("this migration has run: see " + str(record.relative_to(root)))
    pinned = json.loads((root / "vectors/definition-hashes-v1.json").read_text())[
        "enrollment.confirm@1"
    ]
    migration = Migration(pinned, definition_hash("enrollment.confirm", S))
    files = sorted(p for p in vectors.glob("*.json"))
    originals = {p.name: p.read_text() for p in files}
    data = {name: json.loads(text) for name, text in originals.items()}

    # Know every lost key before any assertion it made is met.
    def keys(x):
        if isinstance(x, dict):
            for v in x.values():
                keys(v)
        elif isinstance(x, list):
            for v in x:
                keys(v)
        elif isinstance(x, str):
            migration.lost_key(x)
            data = unb64(x) if len(x) >= 16 else None
            if data is not None:
                try:
                    keys(
                        json.loads(
                            data[
                                next(
                                    (len(d) for d in DOMAINS if data.startswith(d)), 0
                                ) :
                            ]
                        )
                    )
                except (ValueError, UnicodeDecodeError):
                    pass

    keys(data)
    found = {x[:6].hex() for x in migration.old_p256}
    if found != set(LOST_KEYS):
        raise SystemExit(
            f"lost keys found {sorted(found)}, expected {sorted(LOST_KEYS)}"
        )
    # To a fixed point: a value learnt late (a receipt's commitment) changes what holds it.
    passes = 0
    while True:
        migration.changed = False
        data = {name: migration.value(value) for name, value in data.items()}
        passes += 1
        if not migration.changed:
            break
        if passes == 20:
            raise SystemExit("no fixed point after 20 passes")
    entries = {}
    for p in files:
        before = json.loads(originals[p.name])
        changes = []
        diff(before, data[p.name], [], changes)
        if changes:
            ensure_ascii = p.name == "receipts.json"
            sort_keys = p.name == "statement-hashes-v1.json"
            p.write_text(
                json.dumps(
                    data[p.name],
                    indent=2,
                    ensure_ascii=ensure_ascii,
                    sort_keys=sort_keys,
                )
                + "\n"
            )
            entries[p.name] = {
                "original_sha256": hashlib.sha256(
                    originals[p.name].encode()
                ).hexdigest(),
                "changes": changes,
            }
    record.parent.mkdir(exist_ok=True)
    record.write_text(
        json.dumps(
            {"lost_keys": LOST_KEYS, "passes": passes, "files": entries}, indent=2
        )
        + "\n"
    )
    print(
        "passes",
        passes,
        "left unsigned (tampered on purpose):",
        sorted(set(migration.unsigned)),
        file=sys.stderr,
    )
    for name, entry in entries.items():
        print(name, len(entry["changes"]), file=sys.stderr)


if __name__ == "__main__":
    main()
