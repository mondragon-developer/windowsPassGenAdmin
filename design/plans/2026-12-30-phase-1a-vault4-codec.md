# VAULT4 Codec Library (Phase 1A) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a self-contained Python library that creates, opens, saves, re-keys and rotates `VAULT4` files, plus a committed set of test vectors that a second implementation (browser JavaScript, later phase) must reproduce.

**Architecture:** A new package `src/vault4/` with one responsibility per module: `keys` (key derivation and wrapping), `entries` (entry schema), `layout` (bytes on disk and the header), `codec` (the vault operations). Nothing in the running app imports it yet; `VAULT3` code is untouched. All randomness enters through an injectable `rng` so the vectors are reproducible.

**Tech Stack:** Python 3.11, `cryptography==51.0.1` (already pinned: `Argon2id`, `HKDF`, `AESGCM`), `unittest`.

**Spec:** `design/2026-12-30-sincronizacion-y-acceso-de-emergencia.md`, section 6. Phase 1B (a separate plan) wires this library into the app: migration from `VAULT3`, sessions that hold the master key, removal of the `.env` verifier.

## Global Constraints

- Python 3.11 only. No new dependency; no change to `requirements*.txt`.
- Master key: 32 random bytes. Content cipher: AES-256-GCM. Key derivation from the master key: HKDF-SHA-256. Passphrase stretching: Argon2id.
- Default Argon2id parameters: memory 65 536 KiB (64 MiB), 3 iterations, 1 lane, 16-byte salt.
- Accepted Argon2id range on read: memory 19 456 to 1 048 576 KiB, iterations 2 to 16, lanes exactly 1. Anything else is rejected before any key derivation runs.
- Every integer stored in a file must be at most 2**53 − 1, so a browser reads the same value.
- Failures raise `src.vault.VaultError` with a message that is safe to show. No key, passphrase or entry value ever appears in an exception message, a `repr` or a log line.
- `VAULT3` (`src/vault.py`) and every existing test stay unchanged and green: `python -m unittest discover -s tests -v` reports 36 existing tests passing plus the new ones.
- Test data is fictitious. No personal names, domains, emails or account identifiers in code, tests or vectors; use `example.invalid`.
- Code comments and identifiers in English, matching the repository.

## Review Focus

1. A passphrase typed on macOS (decomposed accents) and on Windows (composed accents) must open the same vault. Owner: Task 1.
2. A hostile file that asks for gigabytes of Argon2id memory must be rejected before any memory is allocated. Owner: Task 3 (header bounds) and Task 4 (no derivation on rejection).
3. A truncated, empty, garbage or `VAULT3` file handed to the `VAULT4` reader must raise `VaultError`, never `IndexError`, `struct.error`, `JSONDecodeError` or `UnicodeDecodeError`. Owner: Task 3 and Task 4.
4. A decrypted payload with duplicate entry ids, an unknown field or a missing field must reject the whole vault instead of silently dropping data. Owner: Task 2 and Task 4.
5. `repr()` and `str()` of an opened vault must not contain the master key. Owner: Task 4.

---

## File Structure

| File | Responsibility |
|---|---|
| `src/vault4/__init__.py` | Public names re-exported from the modules below. |
| `src/vault4/keys.py` | Passphrase normalization, Argon2id, HKDF labels, wrapping the master key. |
| `src/vault4/entries.py` | The shape of one entry and of the entry list. |
| `src/vault4/layout.py` | Bytes on disk: prefix, header, salts, ciphertext. Header parsing and bounds. |
| `src/vault4/codec.py` | `create`, `open_with_passphrase`, `open_with_key`, `peek`, `save`, `change_passphrase`, `rotate`. |
| `tests/test_vault4.py` | Unit tests for the four modules. |
| `tests/vault4_vectors.py` | Builds the vectors deterministically; `python tests/vault4_vectors.py` rewrites the JSON file. |
| `tests/vectors/vault4.json` | Committed vectors. |
| `tests/test_vault4_vectors.py` | Checks the committed vectors against the library. |
| `tests/run_native.py` | Modify: add the new files to `INPUTS`. |

### On-disk format (decided here, pinned by the vectors)

```
[VAULT4]            8 bytes, ASCII
header_len          4 bytes, unsigned big-endian, 1..4096
header              header_len bytes, UTF-8 JSON
content_salt        32 bytes
nonce               12 bytes
ciphertext          AES-256-GCM output with its 16-byte tag appended
```

Header JSON, exactly these keys:

```json
{"v":4,"vault_id":"<32 hex>","key_id":"<32 hex>","revision":1,
 "slot":{"kdf":"argon2id","m":65536,"t":3,"p":1,
         "salt":"<base64, 16 bytes>","nonce":"<base64, 12 bytes>","wrapped":"<base64, 48 bytes>"}}
```

- Associated data for the content: the first `12 + header_len` bytes of the file, exactly as stored. A reader never re-serializes the header to authenticate it.
- Passphrase bytes: `unicodedata.normalize("NFKC", passphrase).encode("utf-8")`.
- Slot key: `Argon2id(passphrase bytes, slot salt, m, t, p)`, 32 bytes.
- Wrapped master key: `AESGCM(slot key).encrypt(slot nonce, master_key, b"securepass/v4/slot" + bytes.fromhex(vault_id) + bytes.fromhex(key_id))`.
- Labelled derivation: `HKDF-SHA-256(ikm=master_key, salt=<salt>, info=b"securepass/v4/" + label)`, 32 bytes.
  - Content key: label `b"content"`, salt = `content_salt`.
  - Open-vault proof: label `b"server-auth"`, salt = `b""`.
- Payload before encryption: `json.dumps({"entries": [...]}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")`.
- Entry: exactly `id` (32 lowercase hex), `site`, `username`, `password` (non-empty strings), `updated` (integer Unix seconds).

---

### Task 1: Keys

**Files:**
- Create: `src/vault4/__init__.py` (empty for now), `src/vault4/keys.py`
- Test: `tests/test_vault4.py`

**Interfaces:**
- Consumes: `src.vault.VaultError`.
- Produces:
  - `KdfParams(memory_kib: int = 65_536, iterations: int = 3, lanes: int = 1)`, frozen dataclass, with `check() -> KdfParams` raising `VaultError("Unsupported key settings.")` outside the accepted range.
  - `normalize(passphrase: str) -> bytes`
  - `stretch(passphrase: str, salt: bytes, params: KdfParams) -> bytes`
  - `derive(master_key: bytes, label: bytes, salt: bytes = b"") -> bytes`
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


class Keys(unittest.TestCase):
    def test_normalize_makes_composed_and_decomposed_equal(self):
        composed, decomposed = "canci\u00f3n de cuna larga", "cancio\u0301n de cuna larga"
        self.assertNotEqual(composed, decomposed)
        self.assertEqual(keys.normalize(composed), keys.normalize(decomposed))
        self.assertEqual(keys.stretch(composed, SALT, FAST), keys.stretch(decomposed, SALT, FAST))

    def test_normalize_rejects_non_text_and_empty(self):
        for bad in (None, b"bytes", "", 7):
            with self.assertRaises(VaultError):
                keys.normalize(bad)

    def test_stretch_known_answer(self):
        # RFC 9106 does not give a vector for these exact inputs; this pins our call.
        self.assertEqual(len(keys.stretch(PHRASE, SALT, FAST)), 32)
        self.assertEqual(keys.stretch(PHRASE, SALT, FAST), keys.stretch(PHRASE, SALT, FAST))
        self.assertNotEqual(keys.stretch(PHRASE, SALT, FAST), keys.stretch(PHRASE, bytes(16), FAST))

    def test_params_outside_range_rejected_before_deriving(self):
        bad = [keys.KdfParams(19_455, 2), keys.KdfParams(1_048_577, 2), keys.KdfParams(19_456, 1),
               keys.KdfParams(19_456, 17), keys.KdfParams(19_456, 2, 2), keys.KdfParams(True, 2),
               keys.KdfParams("65536", 3)]
        with patch("src.vault4.keys.Argon2id") as argon:
            for params in bad:
                with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                    keys.stretch(PHRASE, SALT, params)
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                keys.stretch(PHRASE, b"short", FAST)
            argon.assert_not_called()

    def test_derive_separates_labels_and_salts(self):
        self.assertEqual(len(keys.derive(MK, b"content", bytes(32))), 32)
        self.assertNotEqual(keys.derive(MK, b"content", bytes(32)), keys.derive(MK, b"server-auth"))
        self.assertNotEqual(keys.derive(MK, b"content", bytes(32)), keys.derive(MK, b"content", bytes([1]) * 32))
        self.assertEqual(keys.server_auth(MK), keys.derive(MK, b"server-auth"))

    def test_wrap_round_trip_and_binding(self):
        slot_key, nonce = bytes([7]) * 32, bytes(12)
        aad = keys.slot_aad("00" * 16, "11" * 16)
        self.assertEqual(aad, b"securepass/v4/slot" + bytes(16) + bytes([0x11]) * 16)
        wrapped = keys.wrap(slot_key, MK, nonce, aad)
        self.assertEqual(len(wrapped), 48)
        self.assertEqual(keys.unwrap(slot_key, wrapped, nonce, aad), MK)
        for args in ((bytes([8]) * 32, wrapped, nonce, aad),
                     (slot_key, wrapped, nonce, keys.slot_aad("00" * 16, "22" * 16)),
                     (slot_key, wrapped[:-1] + bytes([wrapped[-1] ^ 1]), nonce, aad)):
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                keys.unwrap(*args)
```

- [ ] **Step 2: Run the tests and see them fail**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: ERROR, `ModuleNotFoundError: No module named 'src.vault4'`.

- [ ] **Step 3: Implement `src/vault4/keys.py`**

Import `Argon2id` by name at module level (the tests patch `src.vault4.keys.Argon2id`) and call `Argon2id(salt=, length=32, iterations=, lanes=, memory_cost=)`; also use `HKDF(algorithm=hashes.SHA256(), length=32, salt=, info=)` and `AESGCM`. `KdfParams.check()` requires each field to be `type(...) is int`. `stretch` calls `params.check()` and checks `len(salt) == 16` before constructing `Argon2id`. `unwrap` turns `cryptography.exceptions.InvalidTag` into `VaultError("Cannot authenticate the entire vault. Check the passphrase and backup.")`, the same text `src/vault.py` uses. Lengths of `slot_key`, `master_key` (32) and `nonce` (12) are checked and raise `VaultError("Unsupported key settings.")`.

- [ ] **Step 4: Run the tests and see them pass**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: 6 tests, OK.

- [ ] **Step 5: Commit**

```bash
git add src/vault4/__init__.py src/vault4/keys.py tests/test_vault4.py
git commit -m "Add VAULT4 key derivation and master-key wrapping"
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

    def test_check_entry_rejects_every_malformed_shape(self):
        good = entries.new_entry(**ITEM, now=1)
        self.assertEqual(entries.check_entry(good), good)
        bad = [None, [], dict(good, extra="x"), {k: v for k, v in good.items() if k != "id"},
               dict(good, site=""), dict(good, password=None), dict(good, username=5),
               dict(good, id="XYZ"), dict(good, id="AB" * 16), dict(good, id="0" * 31),
               dict(good, updated=-1), dict(good, updated=True), dict(good, updated=1.5),
               dict(good, updated=entries.MAX_INT + 1)]
        for entry in bad:
            with self.assertRaisesRegex(VaultError, "Invalid entry"):
                entries.check_entry(entry)

    def test_check_entries_rejects_duplicates_and_non_lists(self):
        one = entries.new_entry(**ITEM, now=1)
        self.assertEqual(entries.check_entries([one]), [one])
        self.assertEqual(entries.check_entries([]), [])
        for value in ([one, dict(one)], {"entries": []}, "x", None):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                entries.check_entries(value)
```

- [ ] **Step 2: Run and see them fail**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: ERROR, `ImportError: cannot import name 'entries'`.

- [ ] **Step 3: Implement `src/vault4/entries.py`**

`new_entry` builds the id as `rng(16).hex()` and `updated` as `int(time.time())` when `now` is `None`, then returns `check_entry(...)`. Messages: `"Invalid entry. Check the site, username and password."` for one entry, `"Invalid vault."` for the list. A malformed member inside a list raises the entry message.

- [ ] **Step 4: Run and see them pass**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: 9 tests, OK.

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


class Layout(unittest.TestCase):
    def test_header_round_trip_is_compact_sorted_ascii(self):
        raw = layout.encode_header(HEADER)
        self.assertEqual(layout.decode_header(raw), HEADER)
        self.assertEqual(raw, json.dumps(json.loads(raw), sort_keys=True, separators=(",", ":")).encode("ascii"))
        self.assertEqual(json.loads(raw)["slot"],
                         dict(kdf="argon2id", m=19_456, t=2, p=1, salt=base64.b64encode(SALT).decode(),
                              nonce=base64.b64encode(bytes(12)).decode(), wrapped=base64.b64encode(bytes(48)).decode()))

    def test_decode_header_rejects_malformed(self):
        good = json.loads(layout.encode_header(HEADER))

        def variant(**changes):
            value = json.loads(json.dumps(good))
            for key, new in changes.items():
                target, _, leaf = key.rpartition("__")
                (value[target] if target else value)[leaf] = new
            return json.dumps(value).encode()

        bad = [b"", b"not json", b"[]", b"\xff\xfe", variant(v=3), variant(extra=1), variant(vault_id="AB" * 16),
               variant(key_id="ab" * 15), variant(revision=0), variant(revision=True), variant(revision=2**53),
               variant(slot__kdf="pbkdf2"), variant(slot__extra=1), variant(slot__salt="!!!"),
               variant(slot__salt=base64.b64encode(bytes(15)).decode()),
               variant(slot__nonce=base64.b64encode(bytes(11)).decode()),
               variant(slot__wrapped=base64.b64encode(bytes(47)).decode())]
        for raw in bad:
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                layout.decode_header(raw)
        for raw in (variant(slot__m=1024), variant(slot__m=2**40), variant(slot__t=1), variant(slot__p=4)):
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                layout.decode_header(raw)

    def test_pack_unpack_round_trip_and_aad(self):
        parts = layout.Parts(b'{"v":4}', bytes(32), bytes(12), bytes(16))
        data = layout.pack(parts)
        self.assertEqual(data[:12], b"[VAULT4]" + (7).to_bytes(4, "big"))
        self.assertEqual(layout.unpack(data), parts)
        self.assertEqual(parts.aad, data[:19])

    def test_unpack_rejects_truncated_garbage_and_other_formats(self):
        data = layout.pack(layout.Parts(b'{"v":4}', bytes(32), bytes(12), bytes(16)))
        bad = [b"", b"[VAULT4]", data[:-1], data[:30], b"[VAULT3]" + data[8:], b"\x00" * 200,
               b"[VAULT4]" + (0).to_bytes(4, "big") + data[12:],
               b"[VAULT4]" + (4097).to_bytes(4, "big") + bytes(5000),
               b"[VAULT4]" + (2**31).to_bytes(4, "big") + data[12:], "text", None]
        for value in bad:
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                layout.unpack(value)
        with self.assertRaisesRegex(VaultError, "Invalid vault"):
            layout.pack(layout.Parts(bytes(4097), bytes(32), bytes(12), bytes(16)))
```

- [ ] **Step 2: Run and see them fail**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: ERROR, `ImportError: cannot import name 'layout'`.

- [ ] **Step 3: Implement `src/vault4/layout.py`**

`encode_header` uses `json.dumps(..., sort_keys=True, separators=(",", ":"))`. `decode_header` requires the exact key sets `{"v","vault_id","key_id","revision","slot"}` and `{"kdf","m","t","p","salt","nonce","wrapped"}`, `type(...) is int` for integers, lowercase hex of length 32 for both ids, `base64.b64decode(..., validate=True)` with lengths 16, 12 and 48, and finishes with `Slot.params.check()` so out-of-range parameters raise `"Unsupported key settings."`. Every other problem, including `UnicodeDecodeError`, `ValueError`, `TypeError`, `KeyError` and `RecursionError`, becomes `VaultError("Invalid vault.")`. `unpack` requires `bytes`, total length at most `MAX_BYTES`, and a ciphertext of at least 16 bytes. `pack` checks the same lengths.

- [ ] **Step 4: Run and see them pass**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: 13 tests, OK.

- [ ] **Step 5: Commit**

```bash
git add src/vault4/layout.py tests/test_vault4.py
git commit -m "Add VAULT4 byte layout and strict header parsing"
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
from src import vault, vault4
from src.vault4 import codec

NEXT = "cobalt meadow pebble evening"


def make(count=2):
    return [entries.new_entry(**dict(ITEM, site=f"site{i}.example.invalid"), now=100 + i) for i in range(count)]


class Codec(unittest.TestCase):
    def setUp(self):
        self.items = make()
        self.data = codec.create(self.items, PHRASE, params=FAST)
        self.opened = codec.open_with_passphrase(self.data, PHRASE)

    def test_create_and_open(self):
        self.assertTrue(self.data.startswith(b"[VAULT4]"))
        self.assertEqual(self.opened.entries, self.items)
        self.assertEqual(self.opened.header.revision, 1)
        self.assertEqual(self.opened.header.slot.params, FAST)
        self.assertEqual(codec.peek(self.data), self.opened.header)
        self.assertEqual(codec.open_with_key(self.data, self.opened.master_key).entries, self.items)
        self.assertEqual(codec.open_with_passphrase(codec.create([], PHRASE, params=FAST), PHRASE).entries, [])
        self.assertNotEqual(codec.create(self.items, PHRASE, params=FAST), self.data)

    def test_plaintext_never_appears_in_file_or_repr(self):
        for secret in (ITEM["password"].encode(), b"example.invalid", self.opened.master_key):
            self.assertNotIn(secret, self.data)
        for text in (repr(self.opened), str(self.opened)):
            self.assertNotIn(self.opened.master_key.hex(), text)
            self.assertNotIn(str(self.opened.master_key), text)
            self.assertNotIn(ITEM["password"], text)

    def test_wrong_secret_and_tampering_fail_without_detail(self):
        flipped = lambda i: self.data[:i] + bytes([self.data[i] ^ 1]) + self.data[i + 1:]
        header_end = 12 + int.from_bytes(self.data[8:12], "big")
        for bad in (flipped(header_end + 5), flipped(header_end + 40), flipped(len(self.data) - 1)):
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                codec.open_with_key(bad, self.opened.master_key)
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_passphrase(self.data, NEXT)
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_key(self.data, bytes(32))
        for key in (b"short", None, "text"):
            with self.assertRaises(VaultError):
                codec.open_with_key(self.data, key)

    def test_header_field_changes_are_detected(self):
        # Rewriting the revision keeps a valid header but must break authentication.
        parts = layout.unpack(self.data)
        header = json.loads(parts.header)
        header["revision"] = 9
        forged = layout.pack(layout.Parts(json.dumps(header, sort_keys=True, separators=(",", ":")).encode(),
                                          parts.content_salt, parts.nonce, parts.ciphertext))
        self.assertEqual(codec.peek(forged).revision, 9)
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_key(forged, self.opened.master_key)

    def test_hostile_parameters_never_reach_argon2(self):
        parts = layout.unpack(self.data)
        header = json.loads(parts.header)
        header["slot"]["m"] = 2**40
        hostile = layout.pack(layout.Parts(json.dumps(header).encode(), parts.content_salt, parts.nonce, parts.ciphertext))
        with patch("src.vault4.keys.Argon2id") as argon:
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                codec.open_with_passphrase(hostile, PHRASE)
            argon.assert_not_called()

    def test_other_formats_and_garbage_raise_vault_error(self):
        old = vault.encode([dict(site="a.example.invalid", username="u", password="p")], PHRASE)
        for value in (old, b"", b"[VAULT4]", self.data[:40], b"\x00" * 64, None):
            for call in (lambda: codec.open_with_passphrase(value, PHRASE), lambda: codec.peek(value),
                         lambda: codec.open_with_key(value, self.opened.master_key)):
                with self.assertRaises(VaultError):
                    call()

    def test_invalid_payload_rejects_whole_vault(self):
        duplicate = [self.items[0], dict(self.items[0])]
        with self.assertRaisesRegex(VaultError, "Invalid vault"):
            codec.create(duplicate, PHRASE, params=FAST)
        with self.assertRaisesRegex(VaultError, "Invalid entry"):
            codec.save(self.opened, [dict(self.items[0], extra=1)])
        with self.assertRaisesRegex(VaultError, "Invalid entry"):
            codec.save(self.opened, [dict(site="a", username="b", password="c")])

    def test_save_keeps_slot_and_key_and_bumps_revision(self):
        more = self.items + [entries.new_entry(**ITEM, now=500)]
        saved = codec.open_with_passphrase(codec.save(self.opened, more), PHRASE)
        self.assertEqual(saved.entries, more)
        self.assertEqual(saved.master_key, self.opened.master_key)
        self.assertEqual(saved.header.slot, self.opened.header.slot)
        self.assertEqual((saved.header.vault_id, saved.header.key_id), (self.opened.header.vault_id, self.opened.header.key_id))
        self.assertEqual(saved.header.revision, 2)

    def test_change_passphrase_keeps_master_key(self):
        changed = codec.change_passphrase(self.opened, NEXT, params=FAST)
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_passphrase(changed, PHRASE)
        after = codec.open_with_passphrase(changed, NEXT)
        self.assertEqual((after.master_key, after.entries), (self.opened.master_key, self.items))
        self.assertEqual((after.header.key_id, after.header.revision), (self.opened.header.key_id, 2))
        self.assertNotEqual(after.header.slot.salt, self.opened.header.slot.salt)
        self.assertEqual(vault4.server_auth(after.master_key), vault4.server_auth(self.opened.master_key))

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

    def test_revision_cannot_pass_the_browser_integer_limit(self):
        top = codec.Opened(self.opened.master_key,
                           layout.Header(self.opened.header.vault_id, self.opened.header.key_id,
                                         entries.MAX_INT, self.opened.header.slot), self.items)
        with self.assertRaisesRegex(VaultError, "Invalid vault"):
            codec.save(top, self.items)

    def test_size_limit(self):
        huge = [entries.new_entry("s.example.invalid", "u", "x" * (17 * 1024 * 1024), now=1)]
        with self.assertRaisesRegex(VaultError, "Vault size limit reached"):
            codec.create(huge, PHRASE, params=FAST)
```

- [ ] **Step 2: Run and see them fail**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: ERROR, `ImportError: cannot import name 'codec'`.

- [ ] **Step 3: Implement `src/vault4/codec.py` and the re-exports in `src/vault4/__init__.py`**

One private function builds a file from `(master_key, header, entry_list, rng)`: validate with `entries.check_entries`, serialize the payload, draw content salt then nonce, derive the content key with label `b"content"`, and encrypt with the header bytes' `Parts.aad`, then `pack`. Before encrypting, raise `VaultError("Vault size limit reached.")` when `12 + len(header) + 32 + 12 + len(payload) + 16` exceeds `layout.MAX_BYTES`. One private function builds a `Slot` from `(passphrase, master_key, vault_id, key_id, params, rng)`. The four writers differ only in which of those they call and in the `rng` order above. `open_with_passphrase` runs `unpack`, `decode_header`, `stretch`, `unwrap`, then the shared decrypt; `open_with_key` requires a 32-byte `bytes` key, raising `VaultError("Unsupported key settings.")` otherwise, and skips to the shared decrypt. The decrypt turns `InvalidTag` into the "Cannot authenticate" `VaultError` and any payload shape problem into `VaultError("Invalid vault.")`. `Opened.entries` is always a fresh list.

- [ ] **Step 4: Run the new tests and the whole suite**

Run: `python -m unittest discover -s tests -p "test_vault4.py" -v`
Expected: 25 tests, OK.

Run: `python -m unittest discover -s tests -v`
Expected: 61 tests, OK (36 existing plus 25).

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
- Consumes: `src.vault4` public API and the `rng` call order from Task 4.
- Produces: `tests/vectors/vault4.json`, the contract the browser implementation must satisfy in a later phase. Top-level shape: `{"format": "VAULT4", "version": 1, "valid": [...], "invalid": [...]}`.

Each `valid` item has: `name`, `passphrase`, `passphrase_variants` (other spellings that must open the same file), `params` (`m`, `t`, `p`), `entries`, `slot_key` (hex), `master_key` (hex), `server_auth` (hex), `content_key` (hex), `file` (base64), and `steps`: a list of `{"op": "save" | "change_passphrase" | "rotate", "passphrase", "entries", "master_key", "server_auth", "file"}` applied in order.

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

Entry ids in vectors come from the same stream (`new_entry(..., now=<fixed>, rng=rng)`), drawn before `create` is called.

Vectors to build:

| Kind | Name | Content |
|---|---|---|
| valid | `default-params` | Default `KdfParams()`, two ASCII entries, steps: `save` with a third entry, `change_passphrase`, `rotate`. |
| valid | `unicode` | Minimum params; passphrase `"canci\u00f3n de cuna larga"` with variant `"cancio\u0301n de cuna larga"`; entries containing `'  á<&"₿, test  '` and an emoji; step: `save`. |
| valid | `empty` | Minimum params, no entries, no steps. |
| invalid | `wrong-passphrase` | The `empty` file with another passphrase; `authenticate`. |
| invalid | `ciphertext-bit-flipped` | Last byte of `empty` XOR 1; `authenticate`. |
| invalid | `revision-rewritten` | `empty` with header revision 2 and nothing else changed; `authenticate`. |
| invalid | `truncated` | `empty` without its last 5 bytes, which leaves a ciphertext of at least 16 bytes; `authenticate`. |
| invalid | `header-length-zero` | Header length field set to 0; `invalid`. |
| invalid | `vault3-prefix` | First 8 bytes replaced by `[VAULT3]`; `invalid`. |
| invalid | `memory-too-large` | Header `m` set to 2**40; `settings`. |
| invalid | `iterations-too-low` | Header `t` set to 1; `settings`. |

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
from src.vault4 import codec, keys

import vault4_vectors

PATH = Path(__file__).parent / "vectors" / "vault4.json"
ERRORS = dict(authenticate="Cannot authenticate", invalid="Invalid vault", settings="Unsupported key settings")


class Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(PATH.read_text(encoding="utf-8"))

    def test_committed_file_matches_generator(self):
        self.assertEqual(self.vectors, vault4_vectors.build())
        self.assertEqual(PATH.read_text(encoding="utf-8"), vault4_vectors.render(vault4_vectors.build()))

    def test_shape(self):
        self.assertEqual((self.vectors["format"], self.vectors["version"]), ("VAULT4", 1))
        self.assertEqual([v["name"] for v in self.vectors["valid"]], ["default-params", "unicode", "empty"])
        self.assertEqual(len(self.vectors["invalid"]), 8)
        self.assertEqual(self.vectors["valid"][0]["params"], dict(m=65_536, t=3, p=1))

    def test_valid_vectors_open_and_expose_expected_keys(self):
        for vector in self.vectors["valid"]:
            with self.subTest(vector["name"]):
                data = base64.b64decode(vector["file"])
                for phrase in [vector["passphrase"], *vector["passphrase_variants"]]:
                    opened = codec.open_with_passphrase(data, phrase)
                    self.assertEqual(opened.entries, vector["entries"])
                    self.assertEqual(opened.master_key.hex(), vector["master_key"])
                header = codec.peek(data)
                self.assertEqual(keys.stretch(vector["passphrase"], header.slot.salt, header.slot.params).hex(),
                                 vector["slot_key"])
                self.assertEqual(vault4.server_auth(opened.master_key).hex(), vector["server_auth"])
                salt = data[12 + int.from_bytes(data[8:12], "big"):][:32]
                self.assertEqual(keys.derive(opened.master_key, b"content", salt).hex(), vector["content_key"])
                for step in vector["steps"]:
                    after = codec.open_with_passphrase(base64.b64decode(step["file"]), step["passphrase"])
                    self.assertEqual(after.entries, step["entries"])
                    self.assertEqual(after.master_key.hex(), step["master_key"])
                    self.assertEqual(vault4.server_auth(after.master_key).hex(), step["server_auth"])

    def test_invalid_vectors_fail_with_the_stated_error(self):
        for vector in self.vectors["invalid"]:
            with self.subTest(vector["name"]):
                with self.assertRaisesRegex(VaultError, ERRORS[vector["error"]]):
                    codec.open_with_passphrase(base64.b64decode(vector["file"]), vector["passphrase"])

    def test_settings_errors_do_not_run_argon2(self):
        with patch("src.vault4.keys.Argon2id") as argon:
            for vector in self.vectors["invalid"]:
                if vector["error"] == "settings":
                    with self.assertRaises(VaultError):
                        codec.open_with_passphrase(base64.b64decode(vector["file"]), vector["passphrase"])
            argon.assert_not_called()
```

- [ ] **Step 2: Run and see it fail**

Run: `python -m unittest discover -s tests -p "test_vault4_vectors.py" -v`
Expected: ERROR, `ModuleNotFoundError: No module named 'vault4_vectors'`.

- [ ] **Step 3: Implement `tests/vault4_vectors.py`**

`build() -> dict` returns the structure above using `stream(name)` per vector and fixed `now` values. `render(vectors: dict) -> str` is `json.dumps(vectors, indent=1, ensure_ascii=True, sort_keys=True) + "\n"`. `main()` writes `render(build())` to `tests/vectors/vault4.json` with `newline="\n"`; guard it with `if __name__ == "__main__"`. The module inserts the repository root into `sys.path` when run as a script so `from src import vault4` resolves.

- [ ] **Step 4: Generate the file and run the tests**

Run: `python tests/vault4_vectors.py && python -m unittest discover -s tests -p "test_vault4_vectors.py" -v`
Expected: `tests/vectors/vault4.json` exists; 5 tests, OK.

Run: `python tests/vault4_vectors.py && git diff --exit-code tests/vectors/vault4.json`
Expected: no output, exit code 0 (the generator is reproducible).

- [ ] **Step 5: Add the new files to `tests/run_native.py`**

Append to `INPUTS`: `"src/vault4/__init__.py"`, `"src/vault4/keys.py"`, `"src/vault4/entries.py"`, `"src/vault4/layout.py"`, `"src/vault4/codec.py"`, `"tests/test_vault4.py"`, `"tests/test_vault4_vectors.py"`, `"tests/vault4_vectors.py"`, `"tests/vectors/vault4.json"`.

- [ ] **Step 6: Run the whole suite**

Run: `python -m unittest discover -s tests -v`
Expected: 66 tests, OK.

- [ ] **Step 7: Commit**

```bash
git add tests/vault4_vectors.py tests/vectors/vault4.json tests/test_vault4_vectors.py tests/run_native.py
git commit -m "Add reproducible VAULT4 test vectors shared with future clients"
```
