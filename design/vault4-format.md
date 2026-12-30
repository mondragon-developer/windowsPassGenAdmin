# VAULT4 file format

This is the exact description of a `VAULT4` file. Every implementation, in any
language, must read and write files exactly as described here, and must pass the
vectors in `tests/vectors/vault4.json`. The Python implementation is `src/vault4/`.

The security of the format does not depend on this document being secret.

## 1. Bytes of a file

| Part | Size | Content |
|---|---|---|
| prefix | 8 bytes | ASCII `[VAULT4]` |
| header length | 4 bytes | unsigned, big-endian, 1 to 4096 |
| header | header length | canonical JSON (section 2) |
| content salt | 32 bytes | random, new on every write |
| nonce | 12 bytes | random, new on every write |
| ciphertext | 16 bytes or more | AES-256-GCM output with its 16-byte tag appended |

A whole file is at most 16 777 216 bytes (16 MiB). Nothing follows the ciphertext.

## 2. Header

A JSON object with exactly these members:

| Member | Value |
|---|---|
| `v` | the integer `4` |
| `vault_id` | 32 lowercase hexadecimal characters; fixed for the life of the vault |
| `key_id` | 32 lowercase hexadecimal characters; new on every rotation |
| `epoch` | integer from 1 to 2^53 − 1; starts at 1 and grows by one on every rotation |
| `revision` | integer from 1 to 2^53 − 1; starts at 1 and grows by one on every write |
| `slot` | an object with exactly the members below |

| `slot` member | Value |
|---|---|
| `kdf` | the string `argon2id` |
| `m` | Argon2id memory in KiB, integer |
| `t` | Argon2id passes, integer |
| `p` | Argon2id lanes, integer |
| `salt` | base64 of 16 bytes |
| `nonce` | base64 of 12 bytes |
| `wrapped` | base64 of 48 bytes |

**One spelling.** The header bytes are the JSON text with members sorted by name at
both levels, no whitespace, integers in plain decimal, and base64 in the standard
alphabet with padding. A reader parses the header, checks it, writes it again from
the values it decoded (re-encoding the base64 values from their bytes) and accepts
the header only if the result equals the stored bytes. This single comparison
refuses whitespace, another member order, a repeated member, `1.0` for `1`, an
escaped character, another text encoding and base64 with spare bits set. A parser
that is lenient about any of these is safe as long as the comparison is made.

## 3. Reading, and the three ways a file is refused

A reader goes through these stages in order and stops at the first refusal.

| Stage | Check | Refusal |
|---|---|---|
| framing | prefix, lengths, total size | invalid |
| header | members and their types as in section 2 | invalid |
| header | `m` from 19 456 to 262 144, `t` from 2 to 8, `p` equal to 1 | unsupported settings |
| header | one spelling (section 2) | invalid |
| slot | the wrapped key opens (section 4) | cannot authenticate |
| content | the ciphertext opens (section 4) | cannot authenticate |
| payload | section 5 | invalid |

A value of the wrong type is a malformed header (invalid), not an unsupported
setting: `"p":true` is invalid, `"p":2` is unsupported. No key is derived before the
slot stage, so a hostile header cannot make a reader spend memory or time. A wrong
passphrase and a tampered file give the same refusal.

The Python implementation raises `VaultError` with `Invalid vault.`,
`Unsupported key settings.` and
`Cannot authenticate the entire vault. Check the passphrase and backup.`

## 4. Keys

- **Passphrase bytes.** The passphrase normalized with Unicode NFKC, then encoded as
  UTF-8. Entry text is never normalized.
- **Slot key.** Argon2id version 1.3 over the passphrase bytes with the slot's salt,
  `m`, `t` and `p`; 32 bytes of output; no secret key and no associated data.
  Writers use `m` 65 536 and `t` 3 unless told otherwise.
- **Wrapped master key.** AES-256-GCM with the slot key and the slot's nonce over the
  32-byte master key. Associated data: the ASCII bytes `securepass/v4/slot`, then
  the 16 bytes of `vault_id`, the 16 bytes of `key_id` and `epoch` as 8 big-endian
  bytes. The result is 48 bytes, and a reader refuses any other size.
- **Content key.** HKDF-SHA-256 with the master key as input keying material, the
  content salt as salt and the ASCII bytes `securepass/v4/content` as info; 32 bytes.
- **Content.** AES-256-GCM with the content key and the file's nonce over the
  payload. Associated data: the first `12 + header length` bytes of the file,
  exactly as stored.
- **Open-vault proof.** HKDF-SHA-256 with the master key, an empty salt and the info
  `securepass/v4/server-auth`; 32 bytes. It shows that its holder opened the vault
  without revealing the master key.

The master key is 32 random bytes. It never appears in a file except wrapped.

## 5. Payload

The decrypted payload is the UTF-8 text of the JSON object `{"entries":[...]}`.

An entry is an object with exactly these members:

| Member | Value |
|---|---|
| `id` | 32 lowercase hexadecimal characters, unique within the vault |
| `site`, `username`, `password` | non-empty strings of well-formed Unicode |
| `updated` | integer from 0 to 2^53 − 1, seconds since 1970-01-01 UTC |

**One spelling here too.** Members sorted by name, no whitespace, integers in plain
decimal, and characters written as themselves in UTF-8: only `"`, `\` and the
control characters below U+0020 are escaped. This is what Python's
`json.dumps(..., ensure_ascii=False, sort_keys=True, separators=(",", ":"))` and
JavaScript's `JSON.stringify` of an object built with sorted members produce. A
reader decodes strict UTF-8, parses, checks the entries, writes the payload again
and accepts it only if the result equals the decrypted bytes. That refuses a
repeated member, a byte-order mark, `1.0` for `1`, an escaped character and any
other difference, without relying on how strict the parser is.

## 6. Writing

| Operation | What changes |
|---|---|
| create | new `vault_id`, `key_id` and master key; `epoch` 1; `revision` 1 |
| save | `revision` + 1; new content salt and nonce; the slot is kept as it is |
| change passphrase | `revision` + 1; a new slot (new salt and nonce) for the same master key |
| rotate | `revision` + 1; `epoch` + 1; new `key_id` and master key; a new slot |

- A writer reads back what it wrote, slot and content, before returning the file. A
  file that its own reader would refuse is never handed out.
- Changing the passphrase or rotating keeps each Argon2id setting of the vault, or
  raises it to the default when it is lower, unless the caller gives settings.
- **A passphrase change does not retire the master key.** Someone who knew the old
  passphrase and kept an older copy of the file can still read whatever is written
  later. Only a rotation shuts them out. An application should rotate when the
  reason for the change is a suspicion.
- Random values are drawn in this order, which the vectors rely on:

| Operation | Draws, in order |
|---|---|
| create | vault id 16, key id 16, master key 32, slot salt 16, slot nonce 12, content salt 32, content nonce 12 |
| save | content salt 32, content nonce 12 |
| change passphrase | slot salt 16, slot nonce 12, content salt 32, content nonce 12 |
| rotate | key id 16, master key 32, slot salt 16, slot nonce 12, content salt 32, content nonce 12 |

## 7. Which file is newer

A device keeps the header of the last file it opened and trusts. It accepts another
file of the same vault only if one of these holds:

- same `epoch`, same `key_id` and a `revision` that is not lower;
- a higher `epoch` and a different `key_id`.

Both headers must come from files that were opened, never from a header that was
only parsed. This is what makes a rotation final: whoever kept a retired master key
can still seal a file under the old header with any revision, and the unchanged
passphrase will open it, but that file stays in the old epoch. It cannot claim a
newer one, because the old slot is sealed to the old epoch and the new slot holds a
key the forger does not have.

## 8. Test vectors

`tests/vectors/vault4.json` is built by `tests/vault4_vectors.py` and is the
contract for every implementation. Every value in it is published, fictitious test
data.

- `valid`: files that must open. Each gives the passphrase, other spellings of it
  that must open the same file, the Argon2id settings, the entries, and the vault
  id, key id, epoch, revision, slot key, master key, content key and open-vault
  proof it must yield, followed by `steps`: later files of the same vault after a
  save, a passphrase change and a rotation, with the same values for each.
- `invalid`: files that must be refused, each with the `error` (`authenticate`,
  `invalid` or `settings`) and the `stage` (`framing`, `header`, `slot`, `content`
  or `payload`) of section 3. The `slot-…` and `payload-…` files are sealed with the
  real master key, so only the slot check or the payload check can refuse them.
- Every random value of a valid vector comes from one stream named after the
  vector: call number `n` for `size` bytes is the concatenation of
  `SHA-256("<name>/<n>/<i>")` for `i` = 0, 1, … cut to `size` bytes. The draws are,
  in order: one id per initial entry; the draws of create; then for each step the
  id of any new entry followed by the draws of that operation. With the recorded
  entries and passphrases this reproduces every valid file byte for byte.

## 9. Known limits

- **Unicode versions.** NFKC is stable for characters that already exist, but a code
  point that is unassigned in one Unicode version can gain a mapping in a later one.
  Two programs built on different Unicode versions (Python 3.11 uses 14) could then
  disagree about a passphrase that contains such a code point. An application must
  refuse new passphrases with code points that are unassigned in the oldest Unicode
  version it supports.
- **Size.** There is no padding: the length of a file follows the total size of its
  entries.
- **A parsed header is not a trusted header.** Ids, epoch and revision mean nothing
  until the file has been opened.
- **A hostile file can still cost one derivation.** A header inside the accepted
  range makes a reader run Argon2id once, with up to 262 144 KiB and 8 passes, before
  the slot refuses it.
