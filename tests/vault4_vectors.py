"""Builds the VAULT4 test vectors; `python tests/vault4_vectors.py` rewrites the committed file."""
import base64
from dataclasses import replace
import hashlib
import itertools
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import vault4
from src.vault4 import keys, layout

PATH = Path(__file__).parent / "vectors" / "vault4.json"
PHRASE = "pelican lantern canyon frost"
OTHER_PHRASE = "cobalt meadow pebble evening"
MINIMUM = vault4.KdfParams(memory_kib=19_456, iterations=2)
NOW = 1_700_000_000
NOTE = ("Every value in this file, passphrases and keys included, is published, fictitious test data. "
        "Never use any of it in a real vault.")


def stream(seed: str):
    """Reproducible bytes for vectors only. Never use outside tests."""
    counter = itertools.count()

    def rng(size: int) -> bytes:
        call = next(counter)
        blocks = (hashlib.sha256(f"{seed}/{call}/{i}".encode()).digest() for i in range(-(-size // 32)))
        return b"".join(blocks)[:size]
    return rng


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _entry(rng, number, site, username, password):
    return vault4.new_entry(site, username, password, now=NOW + number, rng=rng)


def _state(data, passphrase):
    """What a vector records about one file, both for the first one and after each step."""
    opened = vault4.open_with_passphrase(data, passphrase)
    header = opened.header
    return {"passphrase": passphrase, "entries": opened.entries, "key_id": header.key_id,
            "epoch": header.epoch, "revision": header.revision, "master_key": opened.master_key.hex(),
            "slot_key": keys.stretch(passphrase, header.slot.salt, header.slot.params).hex(),
            "content_key": keys.content_key(opened.master_key, layout.unpack(data).content_salt).hex(),
            "server_auth": vault4.server_auth(opened.master_key).hex(), "file": _b64(data)}


def _valid(name, passphrase, params, entry_list, rng, variants=()):
    data = vault4.create(entry_list, passphrase, params=params, rng=rng)
    return {"name": name, **_state(data, passphrase), "passphrase_variants": list(variants),
            "params": {"m": params.memory_kib, "t": params.iterations, "p": params.lanes},
            "vault_id": vault4.peek(data).vault_id, "steps": []}


def _step(vector, op, data, passphrase):
    vector["steps"].append({"op": op, **_state(data, passphrase)})


def _last(vector):
    """Reopen the latest file of a vector: the writers return bytes and leave `Opened` untouched."""
    latest = vector["steps"][-1] if vector["steps"] else vector
    return vault4.open_with_passphrase(base64.b64decode(latest["file"]), latest["passphrase"])


def _default_params():
    name, params = "default-params", vault4.KdfParams()
    rng = stream(name)
    entry_list = [_entry(rng, 0, "mail.example.invalid", "first-user", "amber-Falcon-41!"),
                  _entry(rng, 1, "shop.example.invalid", "second-user", "quiet-Harbor-72?")]
    vector = _valid(name, PHRASE, params, entry_list, rng)

    added = _entry(rng, 2, "forum.example.invalid", "third-user", "silver-Orchard-93#")
    _step(vector, "save", vault4.save(_last(vector), [*entry_list, added], rng=rng), PHRASE)
    _step(vector, "change_passphrase",
          vault4.change_passphrase(_last(vector), OTHER_PHRASE, params=params, rng=rng), OTHER_PHRASE)
    _step(vector, "rotate", vault4.rotate(_last(vector), OTHER_PHRASE, params=params, rng=rng), OTHER_PHRASE)
    rotated = _last(vector)
    _step(vector, "save", vault4.save(rotated, rotated.entries[::-1], rng=rng), OTHER_PHRASE)
    _step(vector, "change_passphrase",
          vault4.change_passphrase(_last(vector), PHRASE, params=params, rng=rng), PHRASE)
    return vector


def _unicode():
    name, phrase = "unicode", "canci\u00f3n de cuna larga"
    rng = stream(name)
    entry_list = [_entry(rng, 0, "accents.example.invalid", "first-user", "  \u00e1<&\"\u20bf, test  "),
                  _entry(rng, 1, "emoji.example.invalid", "second-user-\U0001f511", "plain-Password-15-n\u0303")]
    variants = ["cancio\u0301n de cuna larga", "\uff43anci\u00f3n\u3000de cuna larga"]  # the second needs NFKC
    vector = _valid(name, phrase, MINIMUM, entry_list, rng, variants=variants)
    _step(vector, "save", vault4.save(_last(vector), entry_list[::-1], rng=rng), phrase)
    return vector


def _compact(value, **options):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, **options).encode("utf-8")


def _swap(raw, old, new):
    """Replace `old`, which must be there exactly once, so that no case silently stays valid."""
    if raw.count(old) != 1:
        raise ValueError(f"expected {old!r} exactly once")
    return raw.replace(old, new)


def _header_cases(data):
    """The stored content under another header."""
    parts = layout.unpack(data)
    raw, header = parts.header, json.loads(parts.header)
    salt = header["slot"]["salt"].encode("ascii")
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    memory = f'"m":{header["slot"]["m"]}'.encode("ascii")
    spare_bits = salt[:-3] + bytes([alphabet[alphabet.index(salt[-3]) + 1]]) + b"=="

    def with_header(new):
        return layout.pack(replace(parts, header=new))

    def top(**changes):
        return with_header(_compact({**header, **changes}, sort_keys=True))

    def slot(**changes):
        return top(slot={**header["slot"], **changes})

    return [
        ("wrong-passphrase", data, "authenticate", "slot"),
        ("ciphertext-bit-flipped", data[:-1] + bytes([data[-1] ^ 1]), "authenticate", "content"),
        ("revision-rewritten", top(revision=2), "authenticate", "content"),
        ("truncated", data[:-5], "authenticate", "content"),
        ("header-length-zero", layout.PREFIX + bytes(layout.LENGTH_BYTES) + data[layout.START:],
         "invalid", "framing"),
        ("vault3-prefix", b"[VAULT3]" + data[len(layout.PREFIX):], "invalid", "framing"),
        ("header-not-canonical", with_header(json.dumps(header).encode("ascii")), "invalid", "header"),
        ("header-keys-reordered", with_header(_compact(dict(reversed(header.items())))), "invalid", "header"),
        ("header-repeated-key", with_header(raw[:-1] + b',"v":4}'), "invalid", "header"),
        ("header-revision-float", with_header(_swap(raw, b'"revision":1,', b'"revision":1.0,')),
         "invalid", "header"),
        ("header-base64-spare-bits", with_header(_swap(raw, salt, spare_bits)), "invalid", "header"),
        ("header-id-uppercase", top(vault_id=header["vault_id"].upper()), "invalid", "header"),
        ("header-unknown-field", top(x=1), "invalid", "header"),
        ("header-lanes-boolean", slot(p=True), "invalid", "header"),
        ("header-epoch-zero", top(epoch=0), "invalid", "header"),
        ("header-epoch-not-safe", top(epoch=2**53), "invalid", "header"),
        ("header-revision-zero", top(revision=0), "invalid", "header"),
        ("header-revision-not-safe", top(revision=2**53), "invalid", "header"),
        ("header-memory-as-float", with_header(_swap(raw, memory, memory + b".0")), "invalid", "header"),
        ("header-memory-not-safe", slot(m=2**53), "invalid", "header"),
        ("header-passes-negative", slot(t=-1), "invalid", "header"),
        ("header-misspelled-and-out-of-range",
         with_header(json.dumps({**header, "slot": {**header["slot"], "m": 1024}}).encode("ascii")),
         "invalid", "header"),
        ("memory-too-small", slot(m=19_455), "settings", "header"),
        ("memory-above-ceiling", slot(m=262_145), "settings", "header"),
        ("memory-too-large", slot(m=2**40), "settings", "header"),
        ("iterations-too-low", slot(t=1), "settings", "header"),
        ("iterations-above-ceiling", slot(t=9), "settings", "header"),
        ("lanes-not-one", slot(p=2), "settings", "header"),
    ]


def _forged_cases(data, master_key):
    """Files sealed again with the real master key, so only the slot or the payload can refuse them."""
    rng = stream("invalid")
    raw = layout.unpack(data).header
    entry = _entry(rng, 0, "forged.example.invalid", "caf\u00e9-user", "copper-Meadow-28%")
    good = _compact({"entries": [entry]}, sort_keys=True)

    def sealed(payload, **claims):
        header = _compact({**json.loads(raw), **claims}, sort_keys=True)
        salt, nonce = rng(layout.CONTENT_SALT_BYTES), rng(keys.NONCE_BYTES)
        ciphertext = keys.seal(keys.content_key(master_key, salt), nonce, payload, layout.aad(header))
        return layout.pack(layout.Parts(header, salt, nonce, ciphertext))

    def holding(*items):
        return _compact({"entries": items}, sort_keys=True)

    updated = f'"updated":{entry["updated"]}'.encode("ascii")
    slots = [("slot-vault-id-rewritten", {"vault_id": "ef" * 16}), ("slot-key-id-rewritten", {"key_id": "ef" * 16}),
             ("slot-epoch-rewritten", {"epoch": 2})]
    payloads = [
        ("payload-repeated-key", b'{"entries":[],"entries":[]}'),
        ("payload-duplicate-ids", holding(entry, entry)),
        ("payload-unknown-field", holding({**entry, "x": 1})),
        ("payload-missing-field", holding({name: value for name, value in entry.items() if name != "updated"})),
        ("payload-updated-fraction", holding({**entry, "updated": 1.5})),
        ("payload-number-spelled-as-float", _swap(good, updated, updated + b".0")),
        ("payload-empty-password", holding({**entry, "password": ""})),
        ("payload-invalid-utf8", _swap(good, b"copper", b"copper\xff")),
        ("payload-byte-order-mark", b"\xef\xbb\xbf" + good),
        ("payload-whitespace", json.dumps({"entries": [entry]}, ensure_ascii=False, sort_keys=True).encode("utf-8")),
        ("payload-keys-unsorted", _compact({"entries": [dict(sorted(entry.items(), reverse=True))]})),
        ("payload-escaped-non-ascii", _swap(good, "\u00e9".encode("utf-8"), b"\\u00e9")),
        ("payload-lone-surrogate", _swap(good, "caf\u00e9-user".encode("utf-8"), b"\\ud800")),
        ("payload-updated-negative", holding({**entry, "updated": -1})),
        ("payload-updated-not-safe", holding({**entry, "updated": 2**53})),
        ("payload-id-uppercase", holding({**entry, "id": entry["id"].upper()})),
        ("payload-id-wrong-length", holding({**entry, "id": entry["id"][:-2]})),
    ]
    return ([(name, sealed(b'{"entries":[]}', **claims), "authenticate", "slot") for name, claims in slots]
            + [(name, sealed(payload), "invalid", "payload") for name, payload in payloads])


def _invalid(empty):
    """Files that must be refused, each derived from the valid `empty` file."""
    data = base64.b64decode(empty["file"])
    cases = _header_cases(data) + _forged_cases(data, bytes.fromhex(empty["master_key"]))
    return [{"name": name, "passphrase": OTHER_PHRASE if name == "wrong-passphrase" else PHRASE,
             "file": _b64(file), "error": error, "stage": stage} for name, file, error, stage in cases]


def build() -> dict:
    empty = _valid("empty", PHRASE, MINIMUM, [], stream("empty"))
    return {"format": "VAULT4", "version": 1, "note": NOTE,
            "valid": [_default_params(), _unicode(), empty], "invalid": _invalid(empty)}


def render(vectors: dict) -> str:
    return json.dumps(vectors, indent=1, ensure_ascii=True, sort_keys=True) + "\n"


def main() -> None:
    PATH.parent.mkdir(exist_ok=True)
    PATH.write_text(render(build()), encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
