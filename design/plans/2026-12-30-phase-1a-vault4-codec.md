# VAULT4 Codec Library (Phase 1A) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a self-contained Python library that creates, opens, saves, re-keys and rotates `VAULT4` files, plus a committed set of test vectors that a second implementation (browser JavaScript, later phase) must reproduce.

**Architecture:** A new package `src/vault4/` with one responsibility per module: `keys` (every cryptographic primitive), `entries` (entry schema), `layout` (bytes on disk and the header), `codec` (the vault operations). Nothing in the running app imports it yet; `VAULT3` code is untouched. All randomness enters through an injectable `rng` so the vectors are reproducible.

**Tech Stack:** Python 3.11, `cryptography==51.0.1` (already pinned: `Argon2id`, `HKDF`, `AESGCM`), `unittest`.

**Spec:** `design/2026-12-30-sincronizacion-y-acceso-de-emergencia.md`, section 6. Phase 1B (a separate plan) wires this library into the app: migration from `VAULT3`, sessions that hold the master key, removal of the `.env` verifier.

## Global Constraints

- Python 3.11 only. No new dependency; no change to `requirements*.txt`.
- Master key: 32 random bytes. Content cipher: AES-256-GCM. Key derivation from the master key: HKDF-SHA-256. Passphrase stretching: Argon2id.
- Default Argon2id parameters: memory 65 536 KiB (64 MiB), 3 iterations, 1 lane, 16-byte salt.
- Accepted Argon2id range on read: memory 19 456 to 262 144 KiB, iterations 2 to 8, lanes exactly 1 (Task 6 lowered the ceiling from 1 048 576 KiB and 16 passes). Anything else is rejected before any key derivation runs.
- Every integer stored in a file must be at most 2**53 − 1, so a browser reads the same value.
- A reader accepts a header only in its canonical bytes, the exact bytes a writer produces, so two implementations can never disagree about what a header says.
- `src/vault4/keys.py` is the only module that imports `cryptography`.
- Failures raise `src.vault.VaultError` with a message that is safe to show. No key, passphrase or entry value ever appears in an exception message, a `repr` or a log line.
- `VAULT3` (`src/vault.py`) and every existing test stay unchanged and green: `python -m unittest discover -s tests -v` reports 36 existing tests passing plus the new ones.
- Test data is fictitious. No personal names, domains, emails or account identifiers in code, tests or vectors; use `example.invalid`.
- Code comments and identifiers in English, matching the repository.
- A task that appends to `tests/test_vault4.py` merges its imports and module-level names into the blocks at the top of the file; test classes follow in task order.
- `design/vault4-format.md` is the exact description of the format. Tasks 1 to 5 are kept below as they were executed; where Task 6 or that document differs from them, Task 6 and that document apply.

## Review Focus

1. A passphrase typed on macOS (decomposed accents) and on Windows (composed accents) must open the same vault. Owner: Task 1, and the `unicode` vector in Task 5.
2. A hostile file that asks for gigabytes of Argon2id memory must be rejected before any memory is allocated. Owner: Task 3 (header bounds) and Task 4 (no derivation on rejection).
3. A truncated, empty, garbage or `VAULT3` file handed to the `VAULT4` reader must raise `VaultError`, never `IndexError`, `struct.error`, `JSONDecodeError` or `UnicodeDecodeError`. Owner: Task 3 and Task 4.
4. A payload with duplicate entry ids, a repeated JSON key, an unknown field or a missing field must reject the whole vault instead of silently dropping data, on write and on read of an authentic file. Owner: Task 2 and Task 4.
5. `repr()` and `str()` of an opened vault must not contain the master key. Owner: Task 4.

---

## File Structure

| File | Responsibility |
|---|---|
| `src/vault4/__init__.py` | Public names re-exported from the modules below. |
| `src/vault4/keys.py` | Every cryptographic primitive: passphrase normalization, Argon2id, HKDF labels, AES-256-GCM sealing, wrapping the master key. |
| `src/vault4/entries.py` | The shape of one entry and of the entry list. |
| `src/vault4/layout.py` | Bytes on disk: prefix, header, salts, ciphertext. Header parsing and bounds. |
| `src/vault4/codec.py` | `create`, `open_with_passphrase`, `open_with_key`, `peek`, `save`, `change_passphrase`, `rotate`. |
| `tests/test_vault4.py` | Unit tests for the four modules. |
| `tests/vault4_vectors.py` | Builds the vectors deterministically; `python tests/vault4_vectors.py` rewrites the JSON file. |
| `tests/vectors/vault4.json` | Committed vectors. |
| `tests/test_vault4_vectors.py` | Checks the committed vectors against the library. |
| `tests/run_native.py` | Modify: add the new files to `INPUTS`. |

### On-disk format (decided here, pinned by the vectors)

> Superseded by `design/vault4-format.md` since Task 6: the header gained `epoch`, the slot's associated data ends with the epoch, readers accept one spelling of the payload, and the accepted Argon2id ceiling is lower. What follows is the format as Tasks 1 to 5 built it.

```
[VAULT4]            8 bytes, ASCII
header_len          4 bytes, unsigned big-endian, 1..4096
header              header_len bytes, UTF-8 JSON
content_salt        32 bytes
nonce               12 bytes
ciphertext          AES-256-GCM output with its 16-byte tag appended
```

Header JSON, exactly these keys, written compact with sorted keys (shown here in reading order):

```json
{"v":4,"vault_id":"<32 hex>","key_id":"<32 hex>","revision":1,
 "slot":{"kdf":"argon2id","m":65536,"t":3,"p":1,
         "salt":"<base64, 16 bytes>","nonce":"<base64, 12 bytes>","wrapped":"<base64, 48 bytes>"}}
```

- Canonical header bytes: `json.dumps(header, sort_keys=True, separators=(",", ":")).encode("ascii")`. A reader rejects any other spelling of the same header.
- Associated data for the content: the first `12 + header_len` bytes of the file, exactly as stored.
- Passphrase bytes: `unicodedata.normalize("NFKC", passphrase).encode("utf-8")`.
- Slot key: `Argon2id(passphrase bytes, slot salt, m, t, p)`, 32 bytes.
- Wrapped master key: `AESGCM(slot key).encrypt(slot nonce, master_key, b"securepass/v4/slot" + bytes.fromhex(vault_id) + bytes.fromhex(key_id))`. It is always 48 bytes; a reader refuses any other size, which keeps a crafted blob from being valid under many keys at once.
- Labelled derivation: `HKDF-SHA-256(ikm=master_key, salt=<salt>, info=b"securepass/v4/" + label)`, 32 bytes.
  - Content key: label `b"content"`, salt = `content_salt`.
  - Open-vault proof: label `b"server-auth"`, salt = `b""`.
- Payload before encryption: `json.dumps({"entries": [...]}, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")`.
- Entry: exactly `id` (32 lowercase hex), `site`, `username`, `password` (non-empty strings), `updated` (integer Unix seconds).

---

### Task 1: Keys

**Files:**
- Create: `src/vault4/__init__.py` (empty for now), `src/vault4/keys.py`
- Test: `tests/test_vault4.py`

**Interfaces:**
- Consumes: `src.vault.VaultError`.
- Produces:
  - `KdfParams(memory_kib: int = 65_536, iterations: int = 3, lanes: int = 1)`, frozen dataclass, with `check() -> KdfParams` returning `self` or raising `VaultError("Unsupported key settings.")` outside the accepted range.
  - `normalize(passphrase: str) -> bytes`
  - `stretch(passphrase: str, salt: bytes, params: KdfParams) -> bytes`
  - `derive(master_key: bytes, label: bytes, salt: bytes = b"") -> bytes`
  - `seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes`
  - `unseal(key: bytes, nonce: bytes, sealed: bytes, aad: bytes) -> bytes`
  - `wrap(slot_key: bytes, master_key: bytes, nonce: bytes, aad: bytes) -> bytes`
  - `unwrap(slot_key: bytes, wrapped: bytes, nonce: bytes, aad: bytes) -> bytes`
  - `server_auth(master_key: bytes) -> bytes`
  - `slot_aad(vault_id: str, key_id: str) -> bytes`

- [ ] **Step 1: Write the failing tests**

```python
"""VAULT4 library tests. Synthetic data only."""
import unittest
from unittest.mock import patch

from src.vault import VaultError
from src.vault4 import keys

FAST = keys.KdfParams(memory_kib=19_456, iterations=2)
PHRASE = "pelican lantern canyon frost"
SALT = bytes(range(16))
MK = bytes(range(32))
# Known answers, computed with independent implementations (the reference Argon2
# library, an HMAC-based HKDF and a second AES-GCM) when the plan was written.
STRETCH_KAT = "a3acf7a360459b7199d2230d148e59d7a1ea1444e4a91222164f9d4033d19267"
CONTENT_KAT = "24ba69391decf868a2d00842ab029b1fb85b0caa2ea8aaa895463b12c002cda4"
SERVER_AUTH_KAT = "89ee539470b0c9076daf6bfb16841bed41a768d93c0661509abe753a20cddab1"
SEAL_KAT = "a1f5921e3add0f0fb38df93466db5aea8561ff8ef06947"
WRAP_KAT = ("61d9a6b1ff970defe90e856fc87645a1adfebbea67c9bd4c0e0c9ad353f40479"
            "d892d379541c33bfc653ace2330e9641")


class Keys(unittest.TestCase):
    def test_normalize_makes_composed_and_decomposed_equal(self):
        composed, decomposed = "canci\u00f3n de cuna larga", "cancio\u0301n de cuna larga"
        self.assertNotEqual(composed, decomposed)
        self.assertEqual(keys.normalize(composed), keys.normalize(decomposed))
        self.assertEqual(keys.normalize(composed), composed.encode("utf-8"))
        self.assertEqual(keys.normalize("\uff21\ufb01"), b"Afi")  # compatibility forms fold too
        self.assertEqual(keys.stretch(composed, SALT, FAST), keys.stretch(decomposed, SALT, FAST))

    def test_normalize_rejects_non_text_empty_and_unencodable(self):
        for bad in (None, b"bytes", "", 7, "\ud800"):
            with self.assertRaisesRegex(VaultError, "Passphrase required"):
                keys.normalize(bad)

    def test_stretch_known_answer(self):
        self.assertEqual(keys.stretch(PHRASE, SALT, FAST).hex(), STRETCH_KAT)
        self.assertNotEqual(keys.stretch(PHRASE, bytes(16), FAST).hex(), STRETCH_KAT)
        self.assertNotEqual(keys.stretch(PHRASE, SALT, keys.KdfParams(19_456, 3)).hex(), STRETCH_KAT)
        self.assertNotEqual(keys.stretch(PHRASE, SALT, keys.KdfParams(19_460, 2)).hex(), STRETCH_KAT)

    def test_params_outside_range_rejected_before_deriving(self):
        bad = [keys.KdfParams(19_455, 2), keys.KdfParams(1_048_577, 2), keys.KdfParams(19_456, 1),
               keys.KdfParams(19_456, 17), keys.KdfParams(19_456, 2, 2), keys.KdfParams(True, 2),
               keys.KdfParams("65536", 3)]
        with patch("src.vault4.keys.Argon2id") as argon:
            for params in bad:
                with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                    params.check()
                with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                    keys.stretch(PHRASE, SALT, params)
            for salt in (b"short", bytes(17), "0123456789abcdef", None):
                with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                    keys.stretch(PHRASE, salt, FAST)
            with self.assertRaisesRegex(VaultError, "Passphrase required"):
                keys.stretch("", SALT, FAST)
            argon.assert_not_called()
        for good in (keys.KdfParams(), FAST, keys.KdfParams(1_048_576, 16)):
            self.assertIs(good.check(), good)

    def test_derive_known_answers_and_separation(self):
        self.assertEqual(keys.derive(MK, b"content", bytes(32)).hex(), CONTENT_KAT)
        self.assertEqual(keys.server_auth(MK).hex(), SERVER_AUTH_KAT)
        self.assertEqual(keys.server_auth(MK), keys.derive(MK, b"server-auth"))
        self.assertNotEqual(keys.derive(MK, b"content", bytes([1]) * 32).hex(), CONTENT_KAT)
        self.assertNotEqual(keys.derive(bytes(32), b"content", bytes(32)).hex(), CONTENT_KAT)
        for key in (b"short", bytes(33), None, "k" * 32):
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                keys.derive(key, b"content")
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                keys.server_auth(key)

    def test_seal_known_answer_round_trip_and_authentication(self):
        key, nonce = bytes([9]) * 32, bytes([3]) * 12
        sealed = keys.seal(key, nonce, b"payload", b"aad")
        self.assertEqual(sealed.hex(), SEAL_KAT)
        self.assertEqual(keys.unseal(key, nonce, sealed, b"aad"), b"payload")
        self.assertEqual(keys.unseal(key, nonce, keys.seal(key, nonce, b"", b""), b""), b"")
        for args in ((bytes(32), nonce, sealed, b"aad"), (key, bytes(12), sealed, b"aad"),
                     (key, nonce, sealed, b"other"), (key, nonce, sealed[:-1], b"aad"),
                     (key, nonce, b"", b"aad")):
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                keys.unseal(*args)
        for bad_key, bad_nonce in ((b"short", nonce), (bytes(33), nonce), (None, nonce), ("k" * 32, nonce),
                                   (key, b"short"), (key, bytes(13)), (key, None)):
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                keys.seal(bad_key, bad_nonce, b"x", b"")
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                keys.unseal(bad_key, bad_nonce, bytes(16), b"")

    def test_wrap_known_answer_round_trip_and_binding(self):
        slot_key, nonce = bytes([7]) * 32, bytes(12)
        aad = keys.slot_aad("00" * 16, "11" * 16)
        self.assertEqual(aad, b"securepass/v4/slot" + bytes(16) + bytes([0x11]) * 16)
        wrapped = keys.wrap(slot_key, MK, nonce, aad)
        self.assertEqual(wrapped.hex(), WRAP_KAT)
        self.assertEqual(len(wrapped), 48)
        self.assertEqual(keys.unwrap(slot_key, wrapped, nonce, aad), MK)
        for args in ((bytes([8]) * 32, wrapped, nonce, aad),
                     (slot_key, wrapped, nonce, keys.slot_aad("00" * 16, "22" * 16)),
                     (slot_key, wrapped[:-1] + bytes([wrapped[-1] ^ 1]), nonce, aad)):
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                keys.unwrap(*args)
        # A wrapped key has one size only, so a crafted blob cannot be valid under many keys.
        for blob in (wrapped[:-1], wrapped + b"\x00", b"", None):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                keys.unwrap(slot_key, blob, nonce, aad)
        with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
            keys.wrap(slot_key, b"short", nonce, aad)
        for ids in (("zz" * 16, "11" * 16), ("00" * 15, "11" * 16), ("00" * 16, "11" * 17), (None, "11" * 16)):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                keys.slot_aad(*ids)
```

- [ ] **Step 2: Run the tests and see them fail**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: ERROR, `ModuleNotFoundError: No module named 'src.vault4'`.

- [ ] **Step 3: Implement `src/vault4/keys.py`**

Import `Argon2id` by name at module level (the tests patch `src.vault4.keys.Argon2id`) and call `Argon2id(salt=, length=32, iterations=, lanes=, memory_cost=)`, where `memory_cost` is in KiB. Use `HKDF(algorithm=hashes.SHA256(), length=32, salt=, info=)` and `AESGCM`.

- `normalize`: `VaultError("Passphrase required.")` unless the value is a non-empty `str` that encodes as UTF-8 after NFKC.
- `KdfParams.check()`: every field `type(...) is int`, memory 19 456 to 1 048 576, iterations 2 to 16, lanes exactly 1.
- `stretch`: checks the parameters, then that the salt is `bytes` of length 16 (`"Unsupported key settings."`), then normalizes, then derives.
- Every `key`, `slot_key` and `master_key` argument must be `bytes` of length 32 and every `nonce` `bytes` of length 12, otherwise `VaultError("Unsupported key settings.")`.
- `seal` and `unseal` are the only AES-256-GCM calls in the package. `unseal` turns `cryptography.exceptions.InvalidTag` into `VaultError("Cannot authenticate the entire vault. Check the passphrase and backup.")`, the text `src/vault.py` already uses.
- `wrap` is `seal` over the master key. `unwrap` requires `wrapped` to be `bytes` of exactly 48 bytes (`VaultError("Invalid vault.")` otherwise) and then is `unseal`.
- `derive`: HKDF-SHA-256 with `info=b"securepass/v4/" + label`. `server_auth(master_key)` is `derive(master_key, b"server-auth")`.
- `slot_aad`: `b"securepass/v4/slot"` followed by the 16 bytes of each id; `VaultError("Invalid vault.")` when either is not hex for exactly 16 bytes.

- [ ] **Step 4: Run the tests and see them pass**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: 7 tests, OK.

- [ ] **Step 5: Commit**

```bash
git add src/vault4/__init__.py src/vault4/keys.py tests/test_vault4.py
git commit -m "Add VAULT4 key derivation, sealing and master-key wrapping"
```

---

### Task 2: Entries

**Files:**
- Create: `src/vault4/entries.py`
- Test: `tests/test_vault4.py` (append)

**Interfaces:**
- Consumes: `src.vault.VaultError`.
- Produces:
  - `MAX_INT = 2**53 - 1`
  - `new_entry(site: str, username: str, password: str, *, now: int | None = None, rng=os.urandom) -> dict`
  - `check_entry(entry) -> dict`
  - `check_entries(entries) -> list[dict]`

- [ ] **Step 1: Write the failing tests**

```python
from src.vault4 import entries

ITEM = dict(site="example.invalid", username="demo", password='  á<&"₿, test  ')


class Entries(unittest.TestCase):
    def test_new_entry_has_id_and_timestamp(self):
        entry = entries.new_entry(**ITEM, now=1_800_000_000, rng=lambda n: bytes(n))
        self.assertEqual(entry, dict(ITEM, id="00" * 16, updated=1_800_000_000))
        self.assertNotEqual(entries.new_entry(**ITEM)["id"], entries.new_entry(**ITEM)["id"])
        self.assertRegex(entries.new_entry(**ITEM)["id"], "^[0-9a-f]{32}$")
        self.assertIs(type(entries.new_entry(**ITEM)["updated"]), int)
        with self.assertRaisesRegex(VaultError, "Invalid entry"):
            entries.new_entry("", "demo", "secret")

    def test_check_entry_rejects_every_malformed_shape(self):
        good = entries.new_entry(**ITEM, now=1)
        self.assertEqual(entries.check_entry(good), good)
        for updated in (0, entries.MAX_INT):
            self.assertEqual(entries.check_entry(dict(good, updated=updated))["updated"], updated)
        bad = [None, [], dict(good, extra="x"), {k: v for k, v in good.items() if k != "id"},
               dict(good, site=""), dict(good, password=None), dict(good, username=5), dict(good, site="\ud800"),
               dict(good, id="XYZ"), dict(good, id="AB" * 16), dict(good, id="0" * 31), dict(good, id=None),
               dict(good, updated=-1), dict(good, updated=True), dict(good, updated=1.5),
               dict(good, updated=entries.MAX_INT + 1)]
        for entry in bad:
            with self.assertRaisesRegex(VaultError, "Invalid entry"):
                entries.check_entry(entry)

    def test_check_entries_rejects_duplicates_and_non_lists(self):
        one, two = entries.new_entry(**ITEM, now=1), entries.new_entry(**ITEM, now=2)
        given = [one, two]
        checked = entries.check_entries(given)
        self.assertEqual(checked, given)
        self.assertIsNot(checked, given)
        self.assertEqual(entries.check_entries([]), [])
        for value in ([one, dict(one)], {"entries": []}, (one,), "x", None):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                entries.check_entries(value)
        with self.assertRaisesRegex(VaultError, "Invalid entry"):
            entries.check_entries([one, dict(two, extra=1)])
```

- [ ] **Step 2: Run and see them fail**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: ERROR, `ImportError: cannot import name 'entries'`.

- [ ] **Step 3: Implement `src/vault4/entries.py`**

`new_entry` builds the id as `rng(16).hex()` and `updated` as `int(time.time())` when `now` is `None`, then returns `check_entry(...)`. `check_entry` accepts only a `dict` with exactly the five keys: `site`, `username` and `password` non-empty `str` that encode as UTF-8 (a lone surrogate does not); `id` a `str` of 32 lowercase hex characters; `updated` with `type(...) is int` and `0 <= updated <= MAX_INT`. `check_entries` accepts only a `list`, checks each member, rejects a repeated id and returns a new list. Messages: `"Invalid entry. Check the site, username and password."` for one entry, `"Invalid vault."` for the list. A malformed member inside a list raises the entry message.

- [ ] **Step 4: Run and see them pass**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: 10 tests, OK.

- [ ] **Step 5: Commit**

```bash
git add src/vault4/entries.py tests/test_vault4.py
git commit -m "Add VAULT4 entry schema with ids and timestamps"
```

---

### Task 3: Layout and header

**Files:**
- Create: `src/vault4/layout.py`
- Test: `tests/test_vault4.py` (append)

**Interfaces:**
- Consumes: `keys.KdfParams`, `entries.MAX_INT`, `src.vault.VaultError`.
- Produces:
  - `PREFIX = b"[VAULT4]"`, `MAX_BYTES = 16 * 1024 * 1024`, `MAX_HEADER = 4096`
  - `Slot(params: KdfParams, salt: bytes, nonce: bytes, wrapped: bytes)`, frozen dataclass
  - `Header(vault_id: str, key_id: str, revision: int, slot: Slot)`, frozen dataclass
  - `encode_header(header: Header) -> bytes`
  - `decode_header(raw: bytes) -> Header`
  - `aad(header: bytes) -> bytes`
  - `Parts(header: bytes, content_salt: bytes, nonce: bytes, ciphertext: bytes)`, frozen dataclass, with property `aad -> bytes`
  - `pack(parts: Parts) -> bytes`
  - `unpack(data: bytes) -> Parts`

- [ ] **Step 1: Write the failing tests**

```python
import base64
import json

from src.vault4 import layout

SLOT = layout.Slot(FAST, SALT, bytes(12), bytes(48))
HEADER = layout.Header("ab" * 16, "cd" * 16, 1, SLOT)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


class Layout(unittest.TestCase):
    def test_header_round_trip_is_compact_sorted_ascii(self):
        raw = layout.encode_header(HEADER)
        self.assertEqual(layout.decode_header(raw), HEADER)
        self.assertEqual(raw, canonical(json.loads(raw)))
        self.assertEqual(json.loads(raw),
                         dict(v=4, vault_id="ab" * 16, key_id="cd" * 16, revision=1,
                              slot=dict(kdf="argon2id", m=19_456, t=2, p=1, salt=base64.b64encode(SALT).decode(),
                                        nonce=base64.b64encode(bytes(12)).decode(),
                                        wrapped=base64.b64encode(bytes(48)).decode())))

    def test_decode_header_rejects_malformed(self):
        raw = layout.encode_header(HEADER)

        def variant(**changes):
            value = json.loads(raw)
            for key, new in changes.items():
                target, _, leaf = key.rpartition("__")
                (value[target] if target else value)[leaf] = new
            return canonical(value)

        self.assertEqual(variant(), raw)
        bad = [b"", b"not json", b"[]", b"\xff\xfe", "text", None, json.dumps(json.loads(raw)).encode("utf-16"),
               variant(v=3), variant(v=True), variant(extra=1), variant(vault_id="AB" * 16),
               variant(key_id="ab" * 15), variant(vault_id=None), variant(revision=0), variant(revision=True),
               variant(revision=2**53), variant(revision="1"), variant(slot=[]), variant(slot__kdf="pbkdf2"),
               variant(slot__extra=1), variant(slot__salt="!!!"), variant(slot__salt=7),
               variant(slot__salt=base64.b64encode(bytes(15)).decode()),
               variant(slot__nonce=base64.b64encode(bytes(11)).decode()),
               variant(slot__wrapped=base64.b64encode(bytes(47)).decode()),
               variant(slot__wrapped=base64.b64encode(bytes(49)).decode())]
        for value in bad:
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                layout.decode_header(value)
        for value in (variant(slot__m=1024), variant(slot__m=2**40), variant(slot__t=1), variant(slot__p=4)):
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                layout.decode_header(value)

    def test_decode_header_accepts_only_canonical_bytes(self):
        raw = layout.encode_header(HEADER)
        good = json.loads(raw)
        reordered = json.dumps(dict(reversed(list(good.items()))), separators=(",", ":")).encode()
        self.assertEqual(json.loads(reordered), good)
        for value in (json.dumps(good).encode(), reordered, raw + b"\n", b" " + raw, raw[:-1] + b',"v":4}',
                      raw.replace(b'"revision":1', b'"revision":1.0'),
                      raw.replace(b'"revision":1', b'"revision":1e0'),
                      raw.replace(b'"argon2id"', b'"\\u0061rgon2id"')):
            self.assertNotEqual(value, raw)
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                layout.decode_header(value)

    def test_encode_header_refuses_what_decode_rejects(self):
        def header(**changes):
            return layout.Header(**dict(dict(vault_id="ab" * 16, key_id="cd" * 16, revision=1, slot=SLOT), **changes))

        self.assertEqual(layout.encode_header(header()), layout.encode_header(HEADER))
        top = header(revision=entries.MAX_INT)
        self.assertEqual(layout.decode_header(layout.encode_header(top)), top)
        for bad in (header(revision=0), header(revision=entries.MAX_INT + 1), header(revision=True),
                    header(vault_id="AB" * 16), header(key_id="cd" * 15), header(vault_id=None),
                    header(slot=layout.Slot(FAST, bytes(15), bytes(12), bytes(48))),
                    header(slot=layout.Slot(FAST, SALT, bytes(11), bytes(48))),
                    header(slot=layout.Slot(FAST, SALT, bytes(12), bytes(47))),
                    header(slot=layout.Slot(FAST, "not bytes", bytes(12), bytes(48))),
                    header(slot=None)):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                layout.encode_header(bad)
        with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
            layout.encode_header(header(slot=layout.Slot(keys.KdfParams(1024, 2), SALT, bytes(12), bytes(48))))

    def test_pack_unpack_round_trip_and_aad(self):
        parts = layout.Parts(b'{"v":4}', bytes(32), bytes(12), bytes(16))
        data = layout.pack(parts)
        self.assertEqual(data[:12], b"[VAULT4]" + (7).to_bytes(4, "big"))
        self.assertEqual(len(data), 12 + 7 + 32 + 12 + 16)
        self.assertEqual(layout.unpack(data), parts)
        self.assertEqual(parts.aad, data[:19])
        self.assertEqual(layout.aad(b'{"v":4}'), data[:19])

    def test_pack_and_unpack_reject_bad_shapes(self):
        data = layout.pack(layout.Parts(b'{"v":4}', bytes(32), bytes(12), bytes(16)))
        bad = [b"", b"[VAULT4]", data[:-1], data[:30], b"[VAULT3]" + data[8:], b"\x00" * 200,
               b"[VAULT4]" + (0).to_bytes(4, "big") + data[12:],
               b"[VAULT4]" + (4097).to_bytes(4, "big") + bytes(5000),
               b"[VAULT4]" + (2**31).to_bytes(4, "big") + data[12:],
               data + bytes(layout.MAX_BYTES), "text", None, bytearray(data)]
        for value in bad:
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                layout.unpack(value)
        for parts in (layout.Parts(bytes(4097), bytes(32), bytes(12), bytes(16)),
                      layout.Parts(b"", bytes(32), bytes(12), bytes(16)),
                      layout.Parts(b"{}", bytes(31), bytes(12), bytes(16)),
                      layout.Parts(b"{}", bytes(32), bytes(11), bytes(16)),
                      layout.Parts(b"{}", bytes(32), bytes(12), bytes(15)),
                      layout.Parts("{}", bytes(32), bytes(12), bytes(16))):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                layout.pack(parts)
```

- [ ] **Step 2: Run and see them fail**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: ERROR, `ImportError: cannot import name 'layout'`.

- [ ] **Step 3: Implement `src/vault4/layout.py`**

`aad(header)` is `PREFIX + len(header).to_bytes(4, "big") + header`, and `Parts.aad` returns `aad(self.header)`. `pack` and `unpack` require `bytes` throughout, a header of 1 to `MAX_HEADER` bytes, a 32-byte content salt, a 12-byte nonce, a ciphertext of at least 16 bytes and a total of at most `MAX_BYTES`; anything else is `VaultError("Invalid vault.")`. Neither looks inside the header.

One private serializer writes a `Header` in the canonical bytes of the format section. `decode_header(raw)`:

1. requires `bytes` and parses them as JSON;
2. requires the exact key sets `{"v","vault_id","key_id","revision","slot"}` and `{"kdf","m","t","p","salt","nonce","wrapped"}`, `v` equal to 4 and `1 <= revision <= entries.MAX_INT` (both `type(...) is int`), `kdf == "argon2id"`, both ids `str` of 32 lowercase hex characters, and `base64.b64decode(..., validate=True)` values of 16, 12 and 48 bytes;
3. builds `KdfParams(m, t, p)` and calls `.check()`, so out-of-range parameters raise `"Unsupported key settings."`;
4. accepts the header only if the private serializer reproduces `raw` byte for byte. This one rule refuses every other spelling: extra whitespace, another key order, a repeated key, `1.0` for `1`, an escaped letter, another text encoding.

Every other problem, including `UnicodeDecodeError`, `ValueError`, `TypeError`, `KeyError`, `AttributeError` and `RecursionError`, becomes `VaultError("Invalid vault.")`.

`encode_header(header)` serializes and returns the bytes only if `decode_header` gives back an equal `Header`; a failure while serializing is `VaultError("Invalid vault.")`. A writer therefore cannot produce a header that a reader refuses.

- [ ] **Step 4: Run and see them pass**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: 16 tests, OK.

- [ ] **Step 5: Commit**

```bash
git add src/vault4/layout.py tests/test_vault4.py
git commit -m "Add VAULT4 byte layout and strict canonical header parsing"
```

---

### Task 4: Codec

**Files:**
- Create: `src/vault4/codec.py`
- Modify: `src/vault4/__init__.py`
- Test: `tests/test_vault4.py` (append)

**Interfaces:**
- Consumes: everything produced by Tasks 1 to 3.
- Produces (also re-exported from `src.vault4`, together with `KdfParams`, `new_entry`, `server_auth`, `PREFIX`):
  - `Opened(master_key: bytes, header: layout.Header, entries: list[dict])`, frozen dataclass declared with `repr=False`
  - `create(entry_list, passphrase: str, *, params: KdfParams = KdfParams(), rng=os.urandom) -> bytes`
  - `open_with_passphrase(data: bytes, passphrase: str) -> Opened`
  - `open_with_key(data: bytes, master_key: bytes) -> Opened`
  - `peek(data: bytes) -> layout.Header` (not authenticated; for comparing ids and revisions only)
  - `save(opened: Opened, entry_list, *, rng=os.urandom) -> bytes`
  - `change_passphrase(opened: Opened, passphrase: str, *, params: KdfParams = KdfParams(), rng=os.urandom) -> bytes`
  - `rotate(opened: Opened, passphrase: str, *, params: KdfParams = KdfParams(), rng=os.urandom) -> bytes`

The order of `rng` calls is part of the interface, because the vectors depend on it:

| Function | `rng` calls, in order |
|---|---|
| `create` | vault id 16, key id 16, master key 32, slot salt 16, slot nonce 12, content salt 32, content nonce 12 |
| `save` | content salt 32, content nonce 12 |
| `change_passphrase` | slot salt 16, slot nonce 12, content salt 32, content nonce 12 |
| `rotate` | key id 16, master key 32, slot salt 16, slot nonce 12, content salt 32, content nonce 12 |

- [ ] **Step 1: Write the failing tests**

```python
import itertools
import os

from src import vault, vault4
from src.vault4 import codec

NEXT = "cobalt meadow pebble evening"


def make(count=2):
    return [entries.new_entry(**dict(ITEM, site=f"site{i}.example.invalid"), now=100 + i) for i in range(count)]


def numbered():
    """A stand-in rng whose n-th call returns bytes of value n, to show which draw went where."""
    calls = itertools.count()
    return lambda size: bytes([next(calls)]) * size


def reheadered(data, **changes):
    """The same file with header fields rewritten canonically and nothing else changed."""
    parts = layout.unpack(data)
    header = json.loads(parts.header)
    for key, new in changes.items():
        target, _, leaf = key.rpartition("__")
        (header[target] if target else header)[leaf] = new
    return layout.pack(layout.Parts(canonical(header), parts.content_salt, parts.nonce, parts.ciphertext))


class Codec(unittest.TestCase):
    def setUp(self):
        self.items = make()
        self.data = codec.create(self.items, PHRASE, params=FAST)
        self.opened = codec.open_with_passphrase(self.data, PHRASE)

    def sealed(self, payload):
        """An authentic file for this vault whose decrypted payload is `payload`."""
        parts = layout.unpack(self.data)
        salt, nonce = os.urandom(32), os.urandom(12)
        key = keys.derive(self.opened.master_key, b"content", salt)
        return layout.pack(layout.Parts(parts.header, salt, nonce, keys.seal(key, nonce, payload, parts.aad)))

    def test_create_and_open(self):
        self.assertTrue(self.data.startswith(b"[VAULT4]"))
        self.assertEqual(self.opened.entries, self.items)
        self.assertEqual(self.opened.header.revision, 1)
        self.assertEqual(self.opened.header.slot.params, FAST)
        self.assertEqual(codec.peek(self.data), self.opened.header)
        again = codec.open_with_key(self.data, self.opened.master_key)
        self.assertEqual((again.entries, again.header, again.master_key),
                         (self.items, self.opened.header, self.opened.master_key))
        self.assertIsNot(again.entries, self.opened.entries)
        self.assertEqual(codec.open_with_passphrase(codec.create([], PHRASE, params=FAST), PHRASE).entries, [])
        other = codec.create(self.items, PHRASE, params=FAST)
        self.assertNotEqual(other, self.data)
        self.assertNotEqual(codec.peek(other).vault_id, self.opened.header.vault_id)
        self.assertEqual(codec.peek(codec.create([], PHRASE)).slot.params, vault4.KdfParams(65_536, 3, 1))

    def test_public_names(self):
        for name in ("Opened", "create", "open_with_passphrase", "open_with_key", "peek", "save",
                     "change_passphrase", "rotate"):
            self.assertIs(getattr(vault4, name), getattr(codec, name), name)
        self.assertIs(vault4.KdfParams, keys.KdfParams)
        self.assertIs(vault4.server_auth, keys.server_auth)
        self.assertIs(vault4.new_entry, entries.new_entry)
        self.assertEqual(vault4.PREFIX, b"[VAULT4]")

    def test_plaintext_never_appears_in_file_or_repr(self):
        for secret in (ITEM["password"].encode(), b"example.invalid", self.opened.master_key):
            self.assertNotIn(secret, self.data)
        for text in (repr(self.opened), str(self.opened)):
            self.assertNotIn(self.opened.master_key.hex(), text)
            self.assertNotIn(str(self.opened.master_key), text)
            self.assertNotIn(ITEM["password"], text)

    def test_wrong_secret_and_tampering_fail_without_detail(self):
        def flipped(index):
            return self.data[:index] + bytes([self.data[index] ^ 1]) + self.data[index + 1:]

        header_end = 12 + int.from_bytes(self.data[8:12], "big")
        for bad in (flipped(header_end + 5), flipped(header_end + 40), flipped(header_end + 50),
                    flipped(len(self.data) - 1)):
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                codec.open_with_key(bad, self.opened.master_key)
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                codec.open_with_passphrase(bad, PHRASE)
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_passphrase(self.data, NEXT)
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_key(self.data, bytes(32))
        for key in (b"short", bytes(33), None, "k" * 32):
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                codec.open_with_key(self.data, key)
        for phrase in ("", None, b"bytes"):
            with self.assertRaisesRegex(VaultError, "Passphrase required"):
                codec.open_with_passphrase(self.data, phrase)

    def test_header_changes_are_detected(self):
        # Each rewrite leaves a well-formed header, so only authentication can catch it.
        for forged in (reheadered(self.data, revision=9), reheadered(self.data, vault_id="ef" * 16),
                       reheadered(self.data, key_id="ef" * 16)):
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                codec.open_with_key(forged, self.opened.master_key)
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                codec.open_with_passphrase(forged, PHRASE)
        self.assertEqual(codec.peek(reheadered(self.data, revision=9)).revision, 9)

    def test_hostile_parameters_never_reach_argon2(self):
        with patch("src.vault4.keys.Argon2id") as argon:
            for hostile in (reheadered(self.data, slot__m=2**40), reheadered(self.data, slot__t=10**6),
                            reheadered(self.data, slot__p=64)):
                for opener in (codec.peek, lambda data: codec.open_with_passphrase(data, PHRASE)):
                    with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                        opener(hostile)
            argon.assert_not_called()

    def test_other_formats_and_garbage_raise_vault_error(self):
        old = vault.encode([dict(site="a.example.invalid", username="u", password="p")], PHRASE)
        openers = (codec.peek, lambda data: codec.open_with_passphrase(data, PHRASE),
                   lambda data: codec.open_with_key(data, self.opened.master_key))
        for value in (old, b"", b"[VAULT4]", self.data[:40], b"\x00" * 64, None, "text"):
            for opener in openers:
                with self.assertRaisesRegex(VaultError, "Invalid vault"):
                    opener(value)

    def test_authentic_but_malformed_payload_is_rejected(self):
        one, two = self.items

        def opened(payload):
            return codec.open_with_key(self.sealed(payload), self.opened.master_key)

        self.assertEqual(opened(json.dumps({"entries": self.items}).encode()).entries, self.items)
        # A JSON parser keeps the last of two equal keys and drops the other without a word.
        repeated_key = ('{"entries":[{"id":"%s","id":"%s","site":"a","username":"b","password":"c","updated":1}]}'
                        % (one["id"], one["id"])).encode()
        for payload in (b"not json", b"[]", b"{}", b'{"items":[]}', b'{"entries":[],"extra":1}', b'{"entries":"x"}',
                        b'{"entries":{}}', b"\xff\xfe", json.dumps({"entries": self.items}).encode("utf-16"),
                        b'{"entries":[],"entries":[]}', repeated_key,
                        json.dumps({"entries": [one, one]}).encode()):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                opened(payload)
        for member in (dict(one, extra=1), {k: v for k, v in one.items() if k != "id"}, dict(two, updated=1.5), "x"):
            with self.assertRaisesRegex(VaultError, "Invalid entry"):
                opened(json.dumps({"entries": [one, member]}).encode())

    def test_invalid_entries_are_refused_on_write(self):
        duplicate = [self.items[0], dict(self.items[0])]
        for write in (lambda items: codec.create(items, PHRASE, params=FAST),
                      lambda items: codec.save(self.opened, items)):
            for items in (duplicate, tuple(self.items)):
                with self.assertRaisesRegex(VaultError, "Invalid vault"):
                    write(items)
            for items in ([dict(self.items[0], extra=1)], [dict(site="a", username="b", password="c")]):
                with self.assertRaisesRegex(VaultError, "Invalid entry"):
                    write(items)

    def test_payload_is_canonical_utf8_json(self):
        parts = layout.unpack(self.data)
        key = keys.derive(self.opened.master_key, b"content", parts.content_salt)
        payload = keys.unseal(key, parts.nonce, parts.ciphertext, parts.aad)
        self.assertEqual(payload, json.dumps({"entries": self.items}, ensure_ascii=False, sort_keys=True,
                                             separators=(",", ":")).encode("utf-8"))
        self.assertIn("₿".encode("utf-8"), payload)
        # The order of the keys inside an entry must not change the bytes written.
        shuffled = [dict(reversed(list(item.items()))) for item in self.items]
        self.assertEqual(codec.save(self.opened, shuffled, rng=numbered()),
                         codec.save(self.opened, self.items, rng=numbered()))

    def test_save_keeps_slot_and_key_and_bumps_revision(self):
        more = self.items + [entries.new_entry(**ITEM, now=500)]
        written = codec.save(self.opened, more)
        saved = codec.open_with_passphrase(written, PHRASE)
        self.assertEqual(saved.entries, more)
        self.assertEqual(saved.master_key, self.opened.master_key)
        self.assertEqual(saved.header.slot, self.opened.header.slot)
        self.assertEqual((saved.header.vault_id, saved.header.key_id),
                         (self.opened.header.vault_id, self.opened.header.key_id))
        self.assertEqual(saved.header.revision, 2)
        self.assertEqual(codec.open_with_key(codec.save(saved, []), saved.master_key).header.revision, 3)
        self.assertEqual(self.opened.entries, self.items)
        self.assertNotEqual(layout.unpack(written).content_salt, layout.unpack(self.data).content_salt)

    def test_change_passphrase_keeps_master_key(self):
        changed = codec.change_passphrase(self.opened, NEXT, params=FAST)
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_passphrase(changed, PHRASE)
        after = codec.open_with_passphrase(changed, NEXT)
        self.assertEqual((after.master_key, after.entries), (self.opened.master_key, self.items))
        self.assertEqual((after.header.vault_id, after.header.key_id, after.header.revision),
                         (self.opened.header.vault_id, self.opened.header.key_id, 2))
        self.assertNotEqual(after.header.slot.salt, self.opened.header.slot.salt)
        self.assertNotEqual(after.header.slot.wrapped, self.opened.header.slot.wrapped)
        self.assertEqual(vault4.server_auth(after.master_key), vault4.server_auth(self.opened.master_key))
        self.assertEqual(codec.open_with_key(changed, self.opened.master_key).entries, self.items)
        with self.assertRaisesRegex(VaultError, "Passphrase required"):
            codec.change_passphrase(self.opened, "", params=FAST)

    def test_rotate_replaces_master_key_and_key_id(self):
        rotated = codec.rotate(self.opened, PHRASE, params=FAST)
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_key(rotated, self.opened.master_key)
        after = codec.open_with_passphrase(rotated, PHRASE)
        self.assertNotEqual(after.master_key, self.opened.master_key)
        self.assertNotEqual(after.header.key_id, self.opened.header.key_id)
        self.assertEqual((after.header.vault_id, after.header.revision, after.entries),
                         (self.opened.header.vault_id, 2, self.items))
        self.assertNotEqual(vault4.server_auth(after.master_key), vault4.server_auth(self.opened.master_key))
        # The slot written before the rotation is bound to the old key id and opens nothing here.
        old_slot = json.loads(layout.unpack(self.data).header)["slot"]
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_passphrase(reheadered(rotated, slot=old_slot), PHRASE)

    def test_rng_draw_order_is_part_of_the_format(self):
        data = codec.create(self.items, PHRASE, params=FAST, rng=numbered())
        opened, parts = codec.open_with_passphrase(data, PHRASE), layout.unpack(data)
        self.assertEqual((opened.header.vault_id, opened.header.key_id, opened.master_key),
                         ("00" * 16, "01" * 16, bytes([2]) * 32))
        self.assertEqual((opened.header.slot.salt, opened.header.slot.nonce, parts.content_salt, parts.nonce),
                         (bytes([3]) * 16, bytes([4]) * 12, bytes([5]) * 32, bytes([6]) * 12))

        parts = layout.unpack(codec.save(opened, self.items, rng=numbered()))
        self.assertEqual((parts.content_salt, parts.nonce), (bytes(32), bytes([1]) * 12))

        changed = codec.change_passphrase(opened, NEXT, params=FAST, rng=numbered())
        header, parts = codec.peek(changed), layout.unpack(changed)
        self.assertEqual((header.slot.salt, header.slot.nonce, parts.content_salt, parts.nonce),
                         (bytes(16), bytes([1]) * 12, bytes([2]) * 32, bytes([3]) * 12))

        rotated = codec.rotate(opened, PHRASE, params=FAST, rng=numbered())
        after, parts = codec.open_with_passphrase(rotated, PHRASE), layout.unpack(rotated)
        self.assertEqual((after.header.key_id, after.master_key), ("00" * 16, bytes([1]) * 32))
        self.assertEqual((after.header.slot.salt, after.header.slot.nonce, parts.content_salt, parts.nonce),
                         (bytes([2]) * 16, bytes([3]) * 12, bytes([4]) * 32, bytes([5]) * 12))

    def test_revision_cannot_pass_the_browser_integer_limit(self):
        header = self.opened.header
        top = codec.Opened(self.opened.master_key,
                           layout.Header(header.vault_id, header.key_id, entries.MAX_INT, header.slot), self.items)
        for write in (lambda: codec.save(top, self.items), lambda: codec.change_passphrase(top, NEXT, params=FAST),
                      lambda: codec.rotate(top, PHRASE, params=FAST)):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                write()

    def test_size_limit(self):
        huge = [entries.new_entry("s.example.invalid", "u", "x" * layout.MAX_BYTES, now=1)]
        with self.assertRaisesRegex(VaultError, "Vault size limit reached"):
            codec.create(huge, PHRASE, params=FAST)
        with self.assertRaisesRegex(VaultError, "Vault size limit reached"):
            codec.save(self.opened, huge)
```

- [ ] **Step 2: Run and see them fail**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: ERROR, `ImportError: cannot import name 'codec'`.

- [ ] **Step 3: Implement `src/vault4/codec.py` and the re-exports in `src/vault4/__init__.py`**

`codec.py` imports nothing from `cryptography`; every primitive goes through `keys`.

Two private builders carry the writing:

- a slot builder, `(passphrase, master_key, vault_id, key_id, params, rng) -> layout.Slot`, which draws the slot salt and then the slot nonce, stretches the passphrase and wraps the master key with `keys.slot_aad(vault_id, key_id)`;
- a file builder, `(master_key, header, entry_list, rng) -> bytes`, which runs `entries.check_entries`, encodes the header, serializes the payload as the format section says, raises `VaultError("Vault size limit reached.")` when `12 + len(header bytes) + 32 + 12 + len(payload) + 16` exceeds `layout.MAX_BYTES`, draws the content salt and then the content nonce, derives the content key with label `b"content"`, seals with `layout.aad(header bytes)` and packs.

The four writers differ only in which builders they call and in the `rng` order of the table. `save`, `change_passphrase` and `rotate` write `revision + 1` and keep `vault_id`; `change_passphrase` and `rotate` re-encrypt `opened.entries`, and `rotate` wraps a new master key under the passphrase it is given.

`peek` is `decode_header(unpack(data).header)`. `open_with_passphrase` runs `unpack`, `decode_header`, `stretch`, `unwrap`, then the shared decrypt. `open_with_key` requires a 32-byte `bytes` key (`"Unsupported key settings."`), runs `unpack` and `decode_header`, then the shared decrypt.

The shared decrypt unseals with `Parts.aad`, decodes the payload as strict UTF-8, parses JSON refusing any object that repeats a key (an `object_pairs_hook`), requires an object whose only key is `entries` and returns `entries.check_entries(...)` in a new `Opened`. A payload that is not such an object is `VaultError("Invalid vault.")`; a malformed member keeps the entry message. The payload is not required to be canonical on read: only holders of the key can write it, and refusing a harmless difference in spelling would lock a user out of their own vault.

- [ ] **Step 4: Run the new tests and the whole suite**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: 32 tests, OK.

Run: `python -m unittest discover -s tests -v`
Expected: 68 tests, OK (36 existing plus 32).

- [ ] **Step 5: Commit**

```bash
git add src/vault4/codec.py src/vault4/__init__.py tests/test_vault4.py
git commit -m "Add VAULT4 create, open, save, passphrase change and rotation"
```

---

### Task 5: Shared test vectors

**Files:**
- Create: `tests/vault4_vectors.py`, `tests/vectors/vault4.json`, `tests/test_vault4_vectors.py`
- Modify: `tests/run_native.py` (the `INPUTS` list)

**Interfaces:**
- Consumes: `src.vault4` public API, `keys`, `layout`, and the `rng` call order from Task 4.
- Produces:
  - `tests/vault4_vectors.py`: `stream(seed: str)`, `build() -> dict`, `render(vectors: dict) -> str`, `main() -> None`
  - `tests/vectors/vault4.json`, the contract the browser implementation must satisfy in a later phase. Top-level shape: `{"format": "VAULT4", "version": 1, "valid": [...], "invalid": [...]}`.

Each `valid` item has: `name`, `passphrase`, `passphrase_variants` (other spellings that must open the same file), `params` (`m`, `t`, `p`), `entries`, `vault_id`, `key_id`, `revision`, `slot_key` (hex), `master_key` (hex), `server_auth` (hex), `content_key` (hex), `file` (base64), and `steps`: a list of `{"op": "save" | "change_passphrase" | "rotate", "passphrase", "entries", "key_id", "revision", "master_key", "server_auth", "file"}` applied in order, each to the result of the one before. A step's `passphrase` is the one in force after it.

Each `invalid` item has: `name`, `passphrase`, `file` (base64), `error` (`"authenticate"`, `"invalid"` or `"settings"`).

Deterministic randomness for the generator, which the tests cannot infer:

```python
def stream(seed: str):
    """Reproducible bytes for vectors only. Never use outside tests."""
    counter = itertools.count()

    def rng(size: int) -> bytes:
        call = next(counter)
        blocks = (hashlib.sha256(f"{seed}/{call}/{i}".encode()).digest() for i in range(-(-size // 32)))
        return b"".join(blocks)[:size]
    return rng
```

Each valid vector uses one `stream(name)` for everything it draws: entry ids first (`new_entry(..., now=<fixed>, rng=rng)`, in order), then `create`, then for each step any new entry id followed by the step's own draws. Timestamps are fixed integers. Sites end in `example.invalid`.

Vectors to build, in this order:

| Kind | Name | Content |
|---|---|---|
| valid | `default-params` | Default `KdfParams()`, passphrase `"pelican lantern canyon frost"`, two ASCII entries. Steps: `save` with a third entry, `change_passphrase` to `"cobalt meadow pebble evening"`, `rotate` with that same passphrase. |
| valid | `unicode` | Minimum params (`m` 19 456, `t` 2); passphrase `"canci\u00f3n de cuna larga"` with two variants, in this order: `"cancio\u0301n de cuna larga"` (decomposed accent) and `"\uff43anci\u00f3n\u3000de cuna larga"` (a full-width letter and an ideographic space, which only NFKC folds, so a client that uses NFC fails here). Two entries: one with password `'  á<&"₿, test  '`, and one with an emoji outside the Basic Multilingual Plane in its username and the decomposed pair `"n\u0303"` in its password. Entry text is stored exactly as given; only passphrases are normalized. Step: `save` with the entries in reverse order. |
| valid | `empty` | Minimum params, passphrase `"pelican lantern canyon frost"`, no entries, no steps. |
| invalid | `wrong-passphrase` | The `empty` file with passphrase `"cobalt meadow pebble evening"`; `authenticate`. |
| invalid | `ciphertext-bit-flipped` | Last byte of `empty` XOR 1; `authenticate`. |
| invalid | `revision-rewritten` | `empty` with header revision 2, canonical, nothing else changed; `authenticate`. |
| invalid | `truncated` | `empty` without its last 5 bytes, which leaves a ciphertext of at least 16 bytes; `authenticate`. |
| invalid | `header-length-zero` | `empty` with the header length field set to 0; `invalid`. |
| invalid | `vault3-prefix` | `empty` with its first 8 bytes replaced by `[VAULT3]`; `invalid`. |
| invalid | `header-not-canonical` | `empty` with the same header written by `json.dumps` with its default separators, length field updated; `invalid`. |
| invalid | `memory-too-large` | `empty` with header `m` set to 2**40, canonical, length field updated; `settings`. |
| invalid | `iterations-too-low` | `empty` with header `t` set to 1, canonical; `settings`. |

Every invalid vector except `wrong-passphrase` carries the passphrase of `empty`.

- [ ] **Step 1: Write the failing test**

```python
"""The committed vectors are the contract for every VAULT4 implementation."""
import base64
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from src import vault4
from src.vault import VaultError
from src.vault4 import codec, keys, layout

import vault4_vectors

PATH = Path(__file__).parent / "vectors" / "vault4.json"
ERRORS = dict(authenticate="Cannot authenticate", invalid="Invalid vault", settings="Unsupported key settings")


class Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(PATH.read_text(encoding="utf-8"))

    def opened(self, expected, data, phrases):
        """Open `data` with every phrase and compare it with one vector item or step."""
        for phrase in phrases:
            opened = codec.open_with_passphrase(data, phrase)
            self.assertEqual(opened.entries, expected["entries"])
            self.assertEqual(opened.master_key.hex(), expected["master_key"])
            self.assertEqual((opened.header.key_id, opened.header.revision),
                             (expected["key_id"], expected["revision"]))
        self.assertEqual(vault4.server_auth(opened.master_key).hex(), expected["server_auth"])
        return opened

    def test_committed_file_matches_generator(self):
        built = vault4_vectors.build()
        self.assertEqual(self.vectors, built)
        self.assertEqual(PATH.read_text(encoding="utf-8"), vault4_vectors.render(built))

    def test_shape(self):
        self.assertEqual((self.vectors["format"], self.vectors["version"]), ("VAULT4", 1))
        self.assertEqual([v["name"] for v in self.vectors["valid"]], ["default-params", "unicode", "empty"])
        self.assertEqual([v["name"] for v in self.vectors["invalid"]],
                         ["wrong-passphrase", "ciphertext-bit-flipped", "revision-rewritten", "truncated",
                          "header-length-zero", "vault3-prefix", "header-not-canonical", "memory-too-large",
                          "iterations-too-low"])
        first, second, third = self.vectors["valid"]
        self.assertEqual(first["params"], dict(m=65_536, t=3, p=1))
        self.assertEqual(second["params"], dict(m=19_456, t=2, p=1))
        self.assertEqual(second["passphrase_variants"],
                         ["cancio\u0301n de cuna larga", "\uff43anci\u00f3n\u3000de cuna larga"])
        # Only passphrases are normalized: entry text must come back exactly as it was stored.
        self.assertTrue(any("n\u0303" in entry["password"] for entry in second["entries"]))
        self.assertEqual((third["entries"], third["steps"], third["revision"]), ([], [], 1))
        saved, changed, rotated = first["steps"]
        self.assertEqual([step["op"] for step in first["steps"]], ["save", "change_passphrase", "rotate"])
        self.assertEqual([step["revision"] for step in first["steps"]], [2, 3, 4])
        self.assertEqual(len(saved["entries"]), len(first["entries"]) + 1)
        self.assertEqual((saved["master_key"], saved["key_id"]), (first["master_key"], first["key_id"]))
        self.assertNotEqual(changed["passphrase"], first["passphrase"])
        self.assertEqual((changed["master_key"], changed["key_id"]), (first["master_key"], first["key_id"]))
        self.assertNotEqual(rotated["master_key"], changed["master_key"])
        self.assertNotEqual(rotated["key_id"], changed["key_id"])
        self.assertNotEqual(rotated["server_auth"], changed["server_auth"])

    def test_valid_vectors_open_and_expose_expected_keys(self):
        for vector in self.vectors["valid"]:
            with self.subTest(vector["name"]):
                data = base64.b64decode(vector["file"])
                opened = self.opened(vector, data, [vector["passphrase"], *vector["passphrase_variants"]])
                slot = opened.header.slot
                self.assertEqual(opened.header.vault_id, vector["vault_id"])
                self.assertEqual(dict(m=slot.params.memory_kib, t=slot.params.iterations, p=slot.params.lanes),
                                 vector["params"])
                self.assertEqual(keys.stretch(vector["passphrase"], slot.salt, slot.params).hex(), vector["slot_key"])
                self.assertEqual(keys.derive(opened.master_key, b"content", layout.unpack(data).content_salt).hex(),
                                 vector["content_key"])
                for step in vector["steps"]:
                    after = self.opened(step, base64.b64decode(step["file"]), [step["passphrase"]])
                    self.assertEqual(after.header.vault_id, vector["vault_id"])

    def test_invalid_vectors_fail_with_the_stated_error(self):
        for vector in self.vectors["invalid"]:
            with self.subTest(vector["name"]):
                with self.assertRaisesRegex(VaultError, ERRORS[vector["error"]]):
                    codec.open_with_passphrase(base64.b64decode(vector["file"]), vector["passphrase"])

    def test_rejected_files_never_run_argon2(self):
        with patch("src.vault4.keys.Argon2id") as argon:
            for vector in self.vectors["invalid"]:
                if vector["error"] != "authenticate":
                    with self.subTest(vector["name"]), self.assertRaises(VaultError):
                        codec.open_with_passphrase(base64.b64decode(vector["file"]), vector["passphrase"])
            argon.assert_not_called()
```

- [ ] **Step 2: Run and see it fail**

Run: `python -m unittest discover -s tests -p "test_vault4_vectors.py" -v`
Expected: ERROR, `ModuleNotFoundError: No module named 'vault4_vectors'`.

- [ ] **Step 3: Implement `tests/vault4_vectors.py`**

`build()` returns the structure above. `render(vectors)` is `json.dumps(vectors, indent=1, ensure_ascii=True, sort_keys=True) + "\n"`. `main()` writes `render(build())` to `tests/vectors/vault4.json` with `newline="\n"`, guarded by `if __name__ == "__main__"`. The module puts the repository root at the front of `sys.path` before it imports `src`, which the script run needs and which is harmless under `unittest`. Invalid files are derived from the `empty` file with `layout.unpack`, `layout.pack` and plain byte edits.

- [ ] **Step 4: Generate the file and run the tests**

Run: `python tests/vault4_vectors.py && python -m unittest discover -s tests -p "test_vault4_vectors.py" -v`
Expected: `tests/vectors/vault4.json` exists; 5 tests, OK.

Run: `python tests/vault4_vectors.py && git diff --exit-code tests/vectors/vault4.json`
Expected after the file is staged or committed: no output, exit code 0 (the generator is reproducible).

- [ ] **Step 5: Add the new files to `tests/run_native.py`**

Append to `INPUTS`: `"src/vault4/__init__.py"`, `"src/vault4/keys.py"`, `"src/vault4/entries.py"`, `"src/vault4/layout.py"`, `"src/vault4/codec.py"`, `"tests/test_vault4.py"`, `"tests/test_vault4_vectors.py"`, `"tests/vault4_vectors.py"`, `"tests/vectors/vault4.json"`.

- [ ] **Step 6: Run the whole suite**

Run: `python -m unittest discover -s tests -v`
Expected: 73 tests, OK.

- [ ] **Step 7: Commit**

```bash
git add tests/vault4_vectors.py tests/vectors/vault4.json tests/test_vault4_vectors.py tests/run_native.py
git commit -m "Add reproducible VAULT4 test vectors shared with future clients"
```

---

### Task 6: Amendments after the final review

The whole-branch review found no defect in what Tasks 1 to 5 were asked to build, but it found that the format itself could be stronger and that the vectors held a second implementation to very little on the reading side. This task applies the decisions taken on those findings. `design/vault4-format.md` is the exact description of the result; read it first.

**Files:**
- Modify: `src/vault4/keys.py`, `src/vault4/layout.py`, `src/vault4/codec.py`, `src/vault4/__init__.py`
- Replace: `tests/test_vault4.py`, `tests/test_vault4_vectors.py` (the amended tests are handed over as files)
- Modify: `tests/vault4_vectors.py`; regenerate `tests/vectors/vault4.json`

**Interfaces (only what changes):**

- `keys.KdfParams.check()`: memory 19 456 to 262 144, iterations 2 to 8, lanes exactly 1.
- `keys.stretch`: a `MemoryError` from the derivation becomes `VaultError("Unsupported key settings.")`.
- `keys.content_key(master_key: bytes, content_salt: bytes) -> bytes`: the content key; the salt must be `bytes` of length 32. Every HKDF label now lives in `keys.py`.
- `keys.slot_aad(vault_id: str, key_id: str, epoch: int) -> bytes`: ids are 32 lowercase hex characters only; `epoch` is a plain `int` from 1 to 2**64 − 1, appended as 8 big-endian bytes; anything else is `VaultError("Invalid vault.")`.
- `layout.Header(vault_id: str, key_id: str, epoch: int, revision: int, slot: Slot)`; the header JSON gains `"epoch"`.
- `layout.decode_header`: `epoch` is a plain `int` from 1 to `MAX_INT`; `m`, `t` or `p` that is not a plain `int` is `"Invalid vault."`, while a plain `int` outside the accepted range stays `"Unsupported key settings."`.
- `layout.not_older(candidate: Header, trusted: Header) -> bool`: section 7 of the format document.
- `layout.unpack`: checks the length before it slices.
- `codec.create` writes `epoch` 1; `codec.rotate` writes `epoch + 1`; the slot is sealed with `keys.slot_aad(vault_id, key_id, epoch)`.
- `codec.change_passphrase(opened, passphrase, *, params=None, rng=os.urandom)` and `codec.rotate(...)` likewise: with `params=None` each Argon2id setting of the vault is kept, or raised to the default when it is lower.
- Reading a payload: strict UTF-8, JSON, an object whose only member is `entries`, valid entries, and the same bytes when written again. Every refusal while reading is `VaultError("Invalid vault.")`, including a malformed entry, and the error is raised outside any `except` block so that it carries no `__context__` (the parser's error holds the decrypted text).
- Every writer reads back the slot it built and the file it built before returning; a mismatch or a refusal is `VaultError("Could not verify the written vault.")`.
- Docstrings: on `save`, `change_passphrase` and `rotate`, that the `Opened` passed in still describes the previous file and the returned bytes must be opened before the next write; on `change_passphrase`, that it does not retire the master key.
- `src.vault4` also re-exports `not_older`.

**Vectors:** a top-level `note` saying the values are published, fictitious test data. Every valid item and every step carries `epoch`, `slot_key` and `content_key`. Every invalid item carries `stage`. The invalid vectors, in this order, all derived from the `empty` vector:

| Name | Error | Stage | Built as |
|---|---|---|---|
| `wrong-passphrase` | authenticate | slot | the file, with passphrase `"cobalt meadow pebble evening"` |
| `ciphertext-bit-flipped` | authenticate | content | last byte XOR 1 |
| `revision-rewritten` | authenticate | content | header revision 2, canonical |
| `truncated` | authenticate | content | without its last 5 bytes |
| `header-length-zero` | invalid | framing | length field set to 0 |
| `vault3-prefix` | invalid | framing | first 8 bytes replaced by `[VAULT3]` |
| `header-not-canonical` | invalid | header | header written by `json.dumps` with default separators |
| `header-keys-reordered` | invalid | header | top-level members in reverse order, compact |
| `header-repeated-key` | invalid | header | `,"v":4` inserted before the closing brace |
| `header-revision-float` | invalid | header | `"revision":1.0` |
| `header-base64-spare-bits` | invalid | header | the character before `==` in the slot salt replaced by the next one of the base64 alphabet |
| `header-id-uppercase` | invalid | header | `vault_id` in upper case |
| `header-unknown-field` | invalid | header | an extra member `"x":1`, canonical |
| `header-lanes-boolean` | invalid | header | `"p":true`, canonical |
| `memory-too-small` | settings | header | `m` 19 455 |
| `memory-above-ceiling` | settings | header | `m` 262 145 |
| `memory-too-large` | settings | header | `m` 2**40 |
| `iterations-too-low` | settings | header | `t` 1 |
| `iterations-above-ceiling` | settings | header | `t` 9 |
| `lanes-not-one` | settings | header | `p` 2 |
| `slot-vault-id-rewritten` | authenticate | slot | header `vault_id` `"ef" * 16`, content `{"entries":[]}` sealed again with the real master key |
| `slot-key-id-rewritten` | authenticate | slot | the same with `key_id` `"ef" * 16` |
| `slot-epoch-rewritten` | authenticate | slot | the same with `epoch` 2 |
| `payload-repeated-key` | invalid | payload | `{"entries":[],"entries":[]}` |
| `payload-duplicate-ids` | invalid | payload | one entry twice |
| `payload-unknown-field` | invalid | payload | an entry with an extra member |
| `payload-missing-field` | invalid | payload | an entry without `updated` |
| `payload-updated-fraction` | invalid | payload | `updated` 1.5 |
| `payload-number-spelled-as-float` | invalid | payload | the canonical payload with `.0` after the value of `updated` |
| `payload-empty-password` | invalid | payload | `password` `""` |
| `payload-invalid-utf8` | invalid | payload | the canonical payload with a byte `0xFF` inside a string |
| `payload-byte-order-mark` | invalid | payload | `EF BB BF` before the canonical payload |
| `payload-whitespace` | invalid | payload | sorted members, default separators |
| `payload-keys-unsorted` | invalid | payload | compact, entry members in reverse order |
| `payload-escaped-non-ascii` | invalid | payload | an accented character written as a `\u` escape |
| `payload-lone-surrogate` | invalid | payload | a string that is the escape `\ud800` |

The files from `header-not-canonical` to `lanes-not-one` keep the stored content and change only the header. The `slot-…` and `payload-…` files are sealed with the master key of `empty` (fresh salt and nonce from one `stream("invalid")`), so the content authenticates and only the slot or the payload check can refuse them; the `payload-…` files keep the header of `empty`.

- [ ] **Step 1: Put the amended tests in place and see them fail**

Run: `python -m unittest discover -s tests -p "test_vault4*.py" -v`
Expected: failures and errors (for example `TypeError` for the new `Header` field and `AttributeError` for `keys.content_key`).

- [ ] **Step 2: Change the four modules**

Follow the interface list above and `design/vault4-format.md`. Do not change `src/vault4/entries.py`.

- [ ] **Step 3: Update the generator and regenerate the vectors**

Run: `python tests/vault4_vectors.py`

- [ ] **Step 4: Run the tests**

Run: `python -m unittest discover -s tests -p "test_vault4*.py" -v`
Expected: 45 tests, OK (39 in `test_vault4.py`, 6 in `test_vault4_vectors.py`).

Run: `python -m unittest discover -s tests -v`
Expected: 81 tests, OK.

- [ ] **Step 5: Commit**

```bash
git add src/vault4 tests/test_vault4.py tests/test_vault4_vectors.py tests/vault4_vectors.py tests/vectors/vault4.json
git commit -m "Bind the slot to a rotation epoch, accept one spelling of the payload, read back every write"
```

---

### Task 7: Format touch-ups before phase 1B

The review of Task 6 found every finding addressed and left five small points, which the owner asked to have done now. `design/vault4-format.md` already describes the result; read it first.

**Files:**
- Modify: `src/vault4/layout.py`, `src/vault4/codec.py`, `src/vault4/__init__.py`
- Replace: `tests/test_vault4.py`, `tests/test_vault4_vectors.py` (the amended tests are handed over as files)
- Modify: `tests/vault4_vectors.py`; regenerate `tests/vectors/vault4.json`

**Interfaces (only what changes):**

- `codec.Opened(master_key, header, entries, by_passphrase: bool = False)`: `open_with_passphrase` sets it to `True`; `open_with_key`, and anything built by hand, leave it `False`.
- `codec.may_replace(opened: Opened, trusted: layout.Header) -> bool`: section 7 of the format document. Opened with the passphrase: `layout.not_older(opened.header, trusted)`. Otherwise: vault id, key id, epoch and slot identical to `trusted` and a revision that is not lower. Re-exported from `src.vault4`.
- Docstrings: `layout.not_older` says it is the rule for a file opened with the passphrase and points to `codec.may_replace`; `codec.open_with_key` says the slot is not checked, so the key id, epoch and slot of the file it returns are whatever the holder of that key wrote.
- `codec.rotate` writes `revision` 1 (and `epoch + 1`, as before). A rotation is therefore possible when the revision is at its limit.
- `layout.decode_header`: `m`, `t` and `p` must be plain integers from 0 to `MAX_INT`, otherwise `"Invalid vault."`; the one-spelling comparison runs before the range check (`KdfParams.check()`), so a misspelled header is `"Invalid vault."` whatever its settings are.

**Vectors:** `default-params` gains two steps after `rotate`: a `save` with the entries in reverse order, then a `change_passphrase` back to `"pelican lantern canyon frost"`. Twelve invalid vectors are added, at the places the amended test's `INVALID` mapping gives:

| Name | Error | Stage | Built as |
|---|---|---|---|
| `header-epoch-zero` | invalid | header | `epoch` 0, canonical |
| `header-epoch-not-safe` | invalid | header | `epoch` 2**53 |
| `header-revision-zero` | invalid | header | `revision` 0 |
| `header-revision-not-safe` | invalid | header | `revision` 2**53 |
| `header-memory-as-float` | invalid | header | `.0` after the value of `m` |
| `header-memory-not-safe` | invalid | header | `m` 2**53 |
| `header-passes-negative` | invalid | header | `t` −1 |
| `header-misspelled-and-out-of-range` | invalid | header | `m` 1024 and the header written by `json.dumps` with default separators |
| `payload-updated-negative` | invalid | payload | `updated` −1 |
| `payload-updated-not-safe` | invalid | payload | `updated` 2**53 |
| `payload-id-uppercase` | invalid | payload | the entry id in upper case |
| `payload-id-wrong-length` | invalid | payload | the entry id without its last two characters |

**Amended after the task review.** The review found the code right and the guard of the held-key rule incomplete: the handed-over test changed the key id and the epoch only together and never the vault id, so a rule that forgot any one of the three still passed. The test now changes each of the three alone, and takes its trusted header from an opened file instead of from `peek`. `header-passes-negative` was added so the shared vectors, and not only the Python tests, pin that a negative setting is malformed rather than unsupported. In `layout`, the comment above the one-spelling comparison no longer lists `1.0`, which the type check refuses before the comparison runs.

- [ ] **Step 1: Put the amended tests in place and see them fail**

Run: `python -m unittest discover -s tests -p "test_vault4*.py" -v`
Expected: failures and errors (for example `AttributeError` for `codec.may_replace`).

- [ ] **Step 2: Change the modules**

- [ ] **Step 3: Update the generator and regenerate the vectors**

Run: `python tests/vault4_vectors.py`

- [ ] **Step 4: Run the tests**

Run: `python -m unittest discover -s tests -p "test_vault4*.py" -v`
Expected: 47 tests, OK (41 in `test_vault4.py`, 6 in `test_vault4_vectors.py`).

Run: `python -m unittest discover -s tests -v`
Expected: 83 tests, OK.

- [ ] **Step 5: Commit**

```bash
git add src/vault4 tests/test_vault4.py tests/test_vault4_vectors.py tests/vault4_vectors.py tests/vectors/vault4.json
git commit -m "Let a rotation restart the revision, pin what a held key proves, compare spelling before ranges"
```
