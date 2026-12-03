# Security design

`@tacet-ink/journal-core` is the cryptographic and server-primitive layer behind [默·Tacet (tacet.ink)](https://tacet.ink), a zero-knowledge journal: once an account is bound, the server stores only ciphertext and hashes, and never learns your passphrase or the content of any note.

This document is the design model and its honest limits. Byte layouts live in the [format spec](https://github.com/tacet-ink/journal-core/blob/main/docs/format-spec.md); the prefix families are summarized in [prefix-reference.md](https://github.com/tacet-ink/journal-core/blob/main/docs/prefix-reference.md); the calls themselves are in [api-reference.md](https://github.com/tacet-ink/journal-core/blob/main/docs/api-reference.md).

## Two key eras

- **Guest era (unbound).** Notes are encrypted with a purely client-derived key `K_u = SHA-256(guestKdfPrefix ‖ identity)`. This is obfuscation-grade, not true E2E: anyone who knows the identity can derive `K_u`.
- **Bound era.** After an account is bound, notes are encrypted with a random 256-bit noteKey. The noteKey is wrapped twice, with the passphrase (KEK) and with the recovery kit (KEK_rec), and only the wrapped forms are uploaded. The E2E promise starts here.
- **From binding on, the passphrase never crosses the wire.** Only PH1 (a client-side hash form) is transmitted, and the server stores only `PH2 = SHA-256(PH1)`.

## In-band versioning

- Payload layout and KDF are defined by the cipher prefix (e.g. `jr1b.` for bound-era ciphertext, `jr3w.` for Argon2id-wrapped note keys). Every prefix is configurable, and the AAD (the anti-shuffle binding) is passed in by the caller.
- Upgrading KDF parameters always means a new prefix. Old prefixes keep decrypting forever; changing the meaning of an existing prefix in place is forbidden.
- Cross-prefix calls always return `null` (prefix guard + AAD + length checks). They never throw and never fall back.
- The passphrase-normalization generation follows the same rule: `jr4w.`/`jr4d.` wrap with `normalizePassphrase` (NFKC-only: no trim, no case-folding), while older prefixes keep deriving from the raw passphrase, so every legacy payload stays decryptable as-is.

## Tamper-evidence

Every AES-GCM operation binds additional authenticated data (AAD). For example, a ciphertext is bound to its note id, so records cannot be shuffled between notes; a moved ciphertext fails to decrypt.

## Extractable rule

- Any key that must go through `exportKey`/wrap (every noteKey generation path) must be imported with `extractable=true` at import time.
- KEK and guest keys are always non-extractable.
- `PinLockConfig` is not an exception: the noteKey it unwraps is always `extractable=true`; this is fixed, not a tunable option.

## Opt-in primitives

The optional contracts are `cipherGuest` / `wrapDual` / `wrapShare` / `pinLock` / `cipherAttach` / `cipherLocal` / `wrap4` / `wrapDual4` / `wrapLocal` / `wrapRec` + `recKekHkdf` / `recKekSalt`.

- **Unconfigured means fallback semantics, never a guess.** The `wrapRec` family keeps using the legacy contract when unconfigured; every other primitive refuses or retires its write path.
- **`wrapRec` and `recKekHkdf` are one unit.** Configure both or neither; a partial configuration is rejected on write (`ERR_REC_CFG_PARTIAL`). With both absent, the legacy form (`jr1w.` + PBKDF2 + AAD `notekey`) stays in force and old blobs always decrypt.
- **Integrations that don't use a primitive are unaffected.** With `cipherGuest` unconfigured the bound path is untouched, the decrypt path rejects the whole guest family, and unknown strings or malformed empty-string configurations are never displayed as plaintext.
- **`wrapLocal` is opt-in, and unconfigured retires its write path.** v1-era deployments that relied on local wrapping during the transitional overlap must configure `wrapLocal` after upgrading to keep local key-wrap writes. The read path still falls back to the legacy blob, so no data is lost.

## Plaintext compatibility rail (`allowPlaintext`, since 0.7.0)

This is an opt-out, not an opt-in: **unconfigured or `true` keeps the current contract unchanged** (unconfigured is byte-identical; closing the rail is an explicit choice by the integrating product).

- **On (default).** `decryptNote` returns legacy unprefixed plaintext as-is, and `makeInboundCipher` accepts plaintext, truncating it at the cap (`cipherMax`) before storing.
- **What the rail carries is unverified content.** The server, or any transport layer, can write into it without any key; it is the only channel for plaintext notes written by old clients.
- **Off (`allowPlaintext: false`, on the client config and the server `CipherFormats`).** Client `decryptNote` returns `null` for any unprefixed string and never yields plaintext. Server `makeInboundCipher` returns `null` for plaintext within the cap, `null` for plaintext over the cap (the truncation cap does not halve its way into accepting fake ciphertext; truncation always breaks it), and `null` for the in-cap pure-base64 convention track (no prefix = content that cannot be verified). The closed state never returns unverified content.
- **Retirement.** The plan was to remove the rail within two minor cycles after 0.7.0, once migration completes; as of 0.11.1 it is still present and still on by default. When it is removed, an integrating product must either configure `allowPlaintext: true` explicitly (accepting unverified content) or accept the removal (old plaintext reads as `null`).
- **Removal is silent for products that have not migrated**: the rail simply disappears and old plaintext notes become unreadable. Inventory your own plaintext before upgrading. See also §12 of [rotation-design.md](https://github.com/tacet-ink/journal-core/blob/main/docs/rotation-design.md).

## Rate-limit key hashing (since 0.11.1)

- Rate-limit keys are normalized by `normalizeRateIp` / `normalizeRateIpCoarse` and then hashed by `rateKeyV1` into a `tr1:` form before they are stored; the `'global'` literal is the one exception.
- The salt is the optional `RATE_KEY_SALT`. **Only with `RATE_KEY_SALT` set is it a pepper; without it the hash is domain separation only and is weak against brute-force dictionaries.**
- Upgrading needs no migration and changes no behavior (429 thresholds and windows are unchanged); existing window rows in the database age out through the existing GC.
- Rotating the salt is a key-domain rollover: cross-window counts are forgotten once, which is acceptable.

## Limits (stated plainly)

- **The guest era is obfuscation-grade, not E2E** (`K_u` is derivable from the identity). The E2E promise starts at binding (random noteKey).
- **PIN-class protection is a threshold, not a wall.** Local lock and the PIN leg of two-factor wrapping use PBKDF2-SHA256 600k. Against the public RTX 4090 benchmark (≈8.8e9 iter/s; **a rate extrapolation, not a measurement**): a 6-digit numeric PIN ≈68 seconds (extrapolated), 8 digits ≈1.9 hours (extrapolated), 6 lowercase alphanumerics ≈41 hours (extrapolated). Measured baseline: a 4-digit PIN was recovered in 28.7 s, measured on a 16-core CPU box. The lock gate is chosen for immediacy; it is not a login-oracle battlefield.
- **Share key scope.** Since v0.3.6, `createShareEnvelope` uses a **one-time** `shareKey` per shared note, and the account master key must never be passed in. Before that, the share path wrapped the account's historical master key (a past incident: sharing wrapped the account master key, so a share recipient could decrypt the whole account). That old form is closed; old blobs still decrypt.
- **`jr1l.` local wrapping is obfuscation-grade, not E2E.** `storeLocalWrap` / `loadLocalWrap` (opt-in `wrapLocal`) derive their KEK from the identity, passphrase-free, the same grade as the guest era. It is deprecated: lock-on-open (`jr1p.` / `jr2p.`, available since 0.5.0) replaces it. The read path keeps working (the old-blob promise is not broken); new integrations should not configure `wrapLocal`, which retires the write path naturally.
- **Master-key rotation is not yet end-to-end.** The design for `rotateNoteKey` is in [rotation-design.md](https://github.com/tacet-ink/journal-core/blob/main/docs/rotation-design.md) (stage 1 design finalized; all §9 decision points adopted; stage 2 implementation is separate work). Since 0.5.1 the primitive family (`KeyRing`, the kid contract, the `jr2b.` `jr2c.` `jr2d.` prefixes and `jr2p.` pinlock2) is on npm (`./client/keyring` subpath + barrel). The end-to-end `rotateNoteKey` flow (server two-phase + client rewrite) has not landed: `changePassphrase` / `upgrade` still rewrap the same noteKey (no data is re-keyed), so a leaked master key has no remedy until the rotation flow lands. Rotation is **forward-only** (after rotation, copies of the old key stop working for new writes); it does not reclaim ciphertext copies that already leaked.
- **Key-ring rollback is closed at the primitive level only** (`RingMacConfig` + monotonic epoch, since 0.7.0; further closed in 0.8.0; external review 2026-11-07 item #3 and 2026-11-10):
  - Without a MAC configured (legacy ring blobs), a compromised server can still push back an old blob (rotation resurrection) or set it to `null` (mirror removal).
  - The core-side remedy: a MAC carried inside the blob (client-side HMAC-SHA256 over `ep<epoch>:<accountId>:<canonical>`; the account domain is mandatory, so the same key yields a different MAC per account, closing the swap-two-accounts attack); fail-closed parsing (declared verification but no key, MAC mismatch, malformed account domain or malformed `mk` → `null`); and the **epoch floor** (in configured mode a missing or <1 epoch throws on write and yields `null` on read; invariant "epoch ≥ 1 ⇔ MAC verified"; a v2 blob with epoch 0 is always `null`, which keeps it distinguishable from the legacy form).
  - Legacy blobs stay readable (epoch = 0) until the consumer opts into `requireMac: true`, after which they are always `null`; when to switch is the consuming product's migration decision.
  - **Multi-device MAC key (0.8.0).** The macKey is always 32 bytes from `getRandomValues` (`generateRingMacKey`), double-wrapped with the passphrase KEK and the recovery KEK (`macKeyWrapped`, same shape as `WrappedForms`), embedded in the blob's `mk` trailing field, covered by the MAC, and uploaded with the blob; the server stays zero-knowledge (it only sees ciphertext). A second device unwraps it with the passphrase alone (`keyRingWrappedMacKey` → the existing unwrap family → `ringMacKeyHexOf` → `parseKeyRing`), so anything written is verifiable on every device. Changing the passphrase rewraps without re-signing.
  - **Every re-emission that bypasses `addEntry` / `retire`** (passphrase-change rewrap, recovery-kit reissue) must call `keyRingBumpEpoch` before serializing; otherwise a second device that recorded the same epoch with a different MAC rejects it forever.
  - **Every transform advances the epoch (0.8.0).** On an epoch-carrying ring, `addEntry` / `retire` add 1 automatically, so serialize always emits the advanced epoch and same-epoch rewrites are eliminated (`keyRingBumpEpoch` stays for compatibility). `keyRingMeetsHighWater` compares against the high-water record (lower epoch → reject; same epoch, different MAC → reject); `parseKeyRing` returns the MAC for v2 blobs, so the high-water record keeps epoch + MAC together.
  - **Residual limits** (inherent to monotonic epochs): a fresh device with no local high-water record trusts on first sight; a v2 blob without an `mk` field (the host did not supply `macKeyWrapped`) is unreadable to other devices (fail-closed; a deployment issue, not an attack surface); and an account that is configured but has never written a v2 blob with epoch ≥ 1 (high-water book still 0) still accepts a strip-both or replayed legacy-state blob in that window (0 ≥ 0).
  - Product-layer follow-ups, outside this library: rejecting a `users.keyring: null` sync, a localStorage high-water book (per-account epoch + MAC), v2 write-side wiring, and carrying the macKey for PinLock. This layer delivers only the primitives and their shapes.
- **Argon2id covers only the Argon-derived passphrase fingerprint.** Argon2id (m=64MiB t=3 p=1) costs an offline GPU attacker roughly 10 to 20 times more than PBKDF2-SHA256 600k (memory-bandwidth-bound; a CPU-side measurement of SHA-256d vs Argon2id gave ≈5×10⁴). The legacy PH1 wire form `SHA-256(pass)` (`ph1Of`, marked `@deprecated`; in-band versioning forbids removing it in place) is not protected by it. Product logins have already switched to the Argon2id-derived PH1 as the primary form (Argon2id PH1 first, legacy hits counted, old ladder rows deleted); in core, `loginRouteCore` keeps accepting legacy hex64 PH1 for sibling integrations and older platforms (in-band versioning).
- **PH1 derivation is defined by each product** (fast hash or Argon2id); this layer only validates the hex64 form.
- **No product layer here.** Routing, quotas, subscriptions, GC and webhooks live in each integrating product.
- **No third-party audit yet.** Without the recovery kit, a lost passphrase cannot be recovered; that is the price of server-side zero knowledge.
