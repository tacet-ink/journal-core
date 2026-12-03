# Error codes

Three layers throw codes: the low-level client primitives (`client/`), the high-level Vault API (`client/vault`), and the server primitives plus the verify gate (`server/`). Usage is in [api-reference.md](https://github.com/tacet-ink/journal-core/blob/main/docs/api-reference.md).

## Client (`client/`)

| Code | Thrown when |
| --- | --- |
| `ERR_NO_IDENTITY` | Empty identity on the guest encrypt face (the decrypt face returns `null` in the same case) |
| `ERR_GUEST_NOT_CONFIGURED` | `encryptNote` without `cipherGuest` configured |
| `ERR_BAD_HEX` | `hexToBytes` given invalid hex (odd length / non-hex characters / empty string) |
| `ERR_WRAP_NOT_CONFIGURED` | Wrap not configured (checked both in the `sealNoteKey` body and at the `wrapNoteKey` entry) |
| `ERR_WRAPTAMPER_LEN32` | `sealNoteKey` given a noteKey that is not 32 bytes (internal contract face) |
| `ERR_DUAL_NOT_CONFIGURED` | `wrapNoteKeyDual` without `wrapDual` / `pinSaltPrefix` configured |
| `ERR_SHARE_NOT_CONFIGURED` | `wrapNoteKeyShare` without `wrapShare` configured |
| `ERR_LOCAL_NOT_CONFIGURED` | `encryptLocal` without `cipherLocal` configured |
| `ERR_ATTACH_NOT_CONFIGURED` | `encryptAttach` without `cipherAttach` configured |
| `ERR_PIN_EMPTY` | `wrapNoteKeyDual/3/4` given an empty PIN (≠ unconfigured — kept as a separate meaning) |
| `ERR_PINLOCK_NOT_CONFIGURED` | pinlock missing any of its three fields |
| `ERR_PINLOCK_EMPTY` | pinlock given an empty PIN |
| `ERR_REC_CFG_PARTIAL` | `wrapRec` / `recKekHkdf` partially configured (the pairing gate refuses to write) |
| `ERR_REC_KEK_SALT` | `recKekSalt` is not 16-byte hex (the HKDF-generation salt domain fails closed) |
| `ERR_JR3W_NOT_CONFIGURED` | `wrapNoteKey3` / `wrapNoteKeyDual3` (and the share face) not configured |
| `ERR_JR3S_NOT_CONFIGURED` | `wrapNoteKeyShare3` without `wrapShare3` configured |
| `ERR_JR4W_NOT_CONFIGURED` | `wrapNoteKey4` without `wrap4` configured |
| `ERR_JR4D_NOT_CONFIGURED` | `wrapNoteKeyDual4` without `wrapDual4` configured |
| `ERR_ARGON2_TAGLEN` | Argon2id carrier returned a tag that is not 32 bytes (carrier contract face) |
| `ERR_ARGON2_UNAVAILABLE` | No Argon2id carrier (Node < 24.7 and no hash-wasm injected — no fallback) |

## High-level Vault API (`client/vault`)

The low-level primitives are unchanged (they throw `'ERR_*'` string errors, and unwrap calls always return `null` — that mixed behavior stays). Translation happens only at the `vault.ts` / `argon-auto.ts` boundary: the high-level API always throws `VaultError`, and callers branch on `code`, never on the message.

Failures deliberately do not distinguish "wrong passphrase" from "tampered ciphertext" (both are the same GCM failure — distinguishing them would create an oracle).

`VaultError` (`e.code`) plus the type guard `isVaultError(e, code?)`: 14 thrown codes + 1 query alias.

| Code | Thrown when |
| --- | --- |
| `ERR_VAULT_CONFIG` | Config field missing or malformed (`app`, `cipher`, `argon.wrap4`, the two recovery fields as one unit…) — an opt-in that is not configured is refused |
| `ERR_VAULT_BAD_RECORD` | `serverRecord` missing its `wrapped`/`salt` fields or the wrong shape (no guessing) |
| `ERR_VAULT_WRAP_UNKNOWN` | The `wrapped` prefix belongs to no configured family (unknown generation / another product's prefix) |
| `ERR_VAULT_WRAP_MISMATCH` | Family recognized but unwrapping failed: wrong passphrase / PIN, or a tampered wrap (deliberately not distinguished) |
| `ERR_VAULT_WRONG_PASSPHRASE` | Query alias (the thrown code is always `WRAP_MISMATCH`): `isVaultError(e, 'ERR_VAULT_WRONG_PASSPHRASE')` and checking `ERR_VAULT_WRAP_MISMATCH` are equivalent both ways; this API never throws this code |
| `ERR_VAULT_PIN_REQUIRED` | Two-factor family (`jr2w.` / `jr3d.` / `jr4d.` shape) without a PIN |
| `ERR_VAULT_BAD_PASSPHRASE` | Passphrase empty or not a string |
| `ERR_VAULT_BAD_PIN` | PIN is empty after normalization |
| `ERR_VAULT_KDF_UNSUPPORTED` | Argon2id carrier missing or broken (zero fallback: no PBKDF2 or zero-filled substitute) |
| `ERR_VAULT_BAD_RECORD_ID` | `recordId` not a string, or empty |
| `ERR_VAULT_BAD_DATA` | Unsupported data shape for encrypt (`undefined`, BigInt, circular JSON, ArrayBuffer-family values other than `Uint8Array`…) |
| `ERR_VAULT_BAD_BLOB` | Ciphertext blob has the wrong shape (prefix / base64 / length / type marker) |
| `ERR_VAULT_DECRYPT` | Ciphertext decryption failed: `recordId` (AAD) mismatch, key mismatch, or tampered ciphertext (deliberately not distinguished) |
| `ERR_VAULT_RECOVERY` | Recovery kit has the wrong shape (recToken not hex64 / 24 words don't match / `wrappedRec` prefix mismatch) or unwrapping failed |
| `ERR_VAULT_INTERNAL` | Unexpected low-level error (`cause` carries the original error) |

## Server (`server/`) and verify gate

| Code | Thrown when |
| --- | --- |
| `ERR_BAD_REQUEST` | Auth flow missing a required field such as PH1 (400 response) |
| `ERR_RATE_LIMITED` | Rate limit hit (429 response) |
| `ERR_RATE_TABLE_NAME` | Rate-limit table name contains illegal characters (SQL face fails closed) |
| `ERR_SQLITE_UNAVAILABLE` | `node:sqlite` missing in the verify-gate environment |
| `ERR_FS_UNAVAILABLE` | `node:fs` missing in the verify-gate environment |

## Notes

- `PinLockConfig`: the noteKey output by unwrapping is always `extractable=true` (a fixed rule, not a tunable option). The config carries only three prefix fields (`pinLock` / `pinLockSaltPrefix` / `pinLockAad`); if any is missing, the call is refused.
- The browser Argon2id carrier needs hash-wasm installed separately and injected with `setArgonLoader()` (details in the header of `src/client/argon2.ts`). Node ≥ 24.7 uses the built-in `node:crypto`, with no injection needed.
