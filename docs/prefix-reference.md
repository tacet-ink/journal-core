# Version-prefix reference

A prefix is a version contract: the payload layout and the KDF are defined by the prefix, and an upgrade means a new prefix. All prefixes are configurable (passed in via config); old prefixes keep decrypting forever, and the meaning of an existing prefix is never changed in place.

The table below lists the 18 prefix rows of the Tacet deployment instance. The authoritative shipped census is the family table in the [format spec](https://github.com/tacet-ink/journal-core/blob/main/docs/format-spec.md): 21 table rows covering 20 distinct data prefixes (`jr1w.` carries two generation rows; the second row is the recovery-kit unconfigured form, folded into the `jr1r.` row's note below). Deployment arithmetic: 18 = 21 − the `jr2p.` row (the Argon2id fast PIN lock, an opt-in library primitive with frozen KAT vectors since 0.5.0) − the `jr3p.` row (the Argon2id reduced-parameter PIN lock, an opt-in library primitive with frozen KAT vectors since 0.12.0) − the second `jr1w.` row. The gate-only control prefix `jr1g.` is not a row of either table (the gate makes it up itself to verify brand parameterization); the designed rotation families (`jr2b.<kid>.` / `jr2c.<kid>.` / `jr2d.<kid>.`, three prefixes) are specified in [rotation-design.md](https://github.com/tacet-ink/journal-core/blob/main/docs/rotation-design.md) and belong to no shipped generation table. Test vectors: [docs/vectors/](https://github.com/tacet-ink/journal-core/tree/main/docs/vectors) (frozen evidence produced by the real primitives; the verify gate checks their presence and shape).

## Prefix family (Tacet deployment instance)

| Prefix | Meaning | KDF | Payload |
| --- | --- | --- | --- |
| `jr1u.` | Guest-era ciphertext | K_u = SHA-256(guestKdfPrefix ‖ identity) | AES-GCM |
| `jr1b.` | Bound-era ciphertext | Random 256-bit noteKey | AES-GCM, AAD binds noteId |
| `jr1c.` | Attachment ciphertext (image attachments; opt-in) | Same as the note key (noteKey or guest key, chosen by the caller) | AES-GCM, AAD `jr1a:<noteId>:<attachId>` |
| `jr1d.` | Local IndexedDB stored ciphertext (notes store; opt-in) | Same as the note key (injected by the caller) | AES-GCM, AAD binds note_id, payload carries its own `v` field |
| `jr1l.` | Local wrap (no passphrase re-entry during a PWA session; opt-in; **deprecated**: obfuscation-grade; replaced by lock-on-open `jr1p.` / `jr2p.`, available since 0.5.0; the read path keeps working, new integrations don't configure `wrapLocal`) | deriveGuestKey = K_u, same as the guest path (identity-derived, passphrase-free) | Same shape as `jr1w.`, AAD `notekey-local` |
| `jr1r.` | Recovery-kit wrap (`wrappedRec` only; v0.2.0 generation; opt-in; one unit with `recKekHkdf`) | HKDF-SHA256(ikm=recToken, salt=recKekSalt (optional), info=`journal-kek-rec-v1:`+recKekHkdf); `jr1r.` is written only when both fields are configured | Same shape as `jr1w.`, AAD `notekey-rec` (partial configuration is refused on write; the legacy form `jr1w.` + PBKDF2 + AAD `notekey` never changes; the new generation reads old, writes new, and tries both) |
| `jr1w.` | Passphrase wrap + recovery-kit wrap (unconfigured generation) | PBKDF2-SHA256 600k (recovery-kit KEK = PBKDF2(recToken, recSaltPrefix‖identity)) | b64(iv[12] ‖ GCM(hex(noteKey))), AAD `notekey` (the recovery kit uses the same AAD as the passphrase wrap; the unconfigured generation shares the shape) |
| `jr2w.` | PIN second-factor combined key (PBKDF2) | PBKDF2 600k(pass) + 2M(pin) → HKDF-SHA256 | pinSalt[16] ‖ iv[12] ‖ GCM, 108B, AAD `notekey2` |
| `jr3w.` | Passphrase wrap (Argon2id) | Argon2id m=64MiB t=3 p=1 tag=32B | Same shape as `jr1w.`, AAD `notekey` |
| `jr3d.` | PIN second-factor combined key (Argon2id) | Argon2id(pass) + Argon2id(pin) → HKDF-SHA256 | Same shape as `jr2w.`, 108B, AAD `notekey2` |
| `jr4w.` | Passphrase wrap (passphrase-normalization v3 generation) | Argon2id(normalizePassphrase(pass), NFKC-only), same parameters | Same shape as `jr1w.`/`jr3w.`, AAD `notekey` |
| `jr4d.` | PIN second-factor combined key (passphrase-normalization v3 generation) | Argon2id(normalizePassphrase(pass)) + Argon2id(pin) → HKDF-SHA256 | Same shape as `jr2w.`/`jr3d.`, 108B, AAD `notekey2` |
| `jrsw.` | Share wrap V1 (PBKDF2; creation retired, the read path is kept alongside the newer generation) | PBKDF2-SHA256 600k | Same shape as `jr1w.`, AAD `notekey-share` (⚠️ never pass the account master noteKey: a share wrap's key scope is that one share; wrapping the master key lets the share recipient decrypt the whole account, as happened in a past incident) |
| `jr3s.` | Single-note share-link wrap (Argon2id; produced by the high-level `createShareEnvelope`) | Argon2id (same parameters) | Same shape as `jr1w.`, AAD `notekey-share` (⚠️ never pass the account master noteKey: a share wrap's key scope is that one share; wrapping the master key lets the share recipient decrypt the whole account, as happened in a past incident) |
| `jr1p.` | Local PIN lock (lock-on-open) | PBKDF2-SHA256 600k (deliberately not Argon2id: unlocking must be instant) | Same shape as `jr2w.`, AAD `notekey-pinlock` |
| `jr5s.` | One-time secret ciphertext (the /secret page's scheme B; since 0.11.0) | None (key = external raw 32-byte S) | b64url(iv[12] ‖ GCM(0x73 ‖ UTF8(plaintext))), AAD `jr5s:<id>` (id = first 32 hex of sha256Hex(b64url(S)); encoding exception = b64url without padding) |
| `jr5e.` | ECDH one-way envelope (request-secret; since 0.11.0) | ECDH P-256 shared ‖ HKDF-SHA256(salt = eph_pub raw 65B, info = AAD) | b64url(eph_pub[65] ‖ iv[12] ‖ GCM(plaintext)); the ephemeral key is discarded after use; AAD passed in by the caller (deployment form `jr5e:<slot_id>`) |
| `jr6e.` | X-Wing one-way envelope (request-secret v2, ML-KEM-768+X25519; since 0.13.0) | X-Wing encapsulated shared secret ‖ HKDF-SHA256(salt = th (SHA-256('jr6e:th' ‖ slot_id ‖ ek ‖ ct_x)), info = AAD) | b64url(ct_x[1120] ‖ iv[12] ‖ GCM(plaintext)); the eseed is discarded after use; AAD = info = deployment form `jr6e:<slot_id>`; the encapsulation enforces the FIPS 203 §7.2 public-key modulus check (a malformed ek fails loud) |

**Guest control prefix.** The verify gate additionally checks guest ciphertext under `jr1g.`, a prefix the gate makes up itself to prove that brand parameterization works. The Tacet deployment instance uses `jr1u.` for guest ciphertext.

**Cross-prefix guarantee.** A call with the wrong prefix always returns `null` (prefix guard + AAD + length checks). It never throws and never downgrades.

## Two naming axes (since `jr4w.` / `jr4d.`)

- **Prefix digit = KDF generation** (`jr1w` → `jr2w` → `jr3w` → `jr4w`): a new generation whenever the KEK input contract changes.
- **"v3 family" wording = PH1 spec generation** (PH1 v3 uses `derivePh1ArgonV3`).
- **Passphrase-normalization v3 generation:** the KEK consumes `normalizePassphrase` (NFKC-only: no trim, no case-insensitivity; case folding is forbidden, so a case difference always yields a different KEK/ph2).
- **Old prefix families never change** (`jr1w.` / `jr3w.` / `jr2w.` / `jr3d.` derive from the raw passphrase; in-band versioning forbids in-place semantic changes). Cross-prefix calls always return `null` (family isolation).
- **What v3 absorbs:** writing variants of the same passphrase (full-width / NFD / NFC) become one KEK/PH2 in the v3 generation; leading/trailing whitespace and case stay deliberately distinct (the v3 contract absorbs only writing-form differences).
- **`jr4d.` has its own KEK2 HKDF info domain:** `'journal-kek2-v1:' + wrapDual4`. For an NFKC-effective passphrase, `jr3d.` and `jr4d.` take the same inputs, so domain separation is carried by the info string; the two frozen KAT blobs decrypt to `null` against each other as evidence.

## Byte-level spec and frozen vectors

- **Format spec:** [docs/format-spec.md](https://github.com/tacet-ink/journal-core/blob/main/docs/format-spec.md) specifies the byte-level wire format of every prefix family: payload layout and field lengths, KDF parameters, AAD strings, and the in-band versioning contract. It is written in Chinese and transcribed from the source; it is not a new contract.
- **Test vectors:** [docs/vectors/](https://github.com/tacet-ink/journal-core/tree/main/docs/vectors) holds JSON vectors: one wrap/encrypt sample per prefix family (`families.json`), known-answer vectors (RFC 9106 Argon2id, the gate's frozen `jr2w.`/`jr3w.`/`jr3d.`/`jr4w.`/`jr4d.`/`jr1r.`/`jr1w.` blobs, and PH1/PH2 credential samples in `kat.json`), and 34 BIP39 samples (`bip39.json`). They were generated once by `scripts/generate-vectors.ts` against the real primitives and committed as frozen evidence; the verify gate checks their presence and shape and does not regenerate them.
