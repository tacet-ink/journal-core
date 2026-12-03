# Usage & API reference

This is the full walkthrough: install and runtime, the module map, the high-level Vault API (create → encrypt → unlock → recover → login credential → server wiring), the low-level primitives, and the share envelope. Error codes are in [error-codes.md](https://github.com/tacet-ink/journal-core/blob/main/docs/error-codes.md); the design behind these calls is in [security-design.md](https://github.com/tacet-ink/journal-core/blob/main/docs/security-design.md).

## Live demo

[https://tacet.ink/secret](https://tacet.ink/secret) is Tacet's one-time sharing site and a live demo of this library's primitives: read-once (the link stops working after one read), zero-account, nothing to install. The server never stores plaintext; encryption and decryption both happen in the browser (end-to-end). The ciphertext is AES-GCM-256 and the link id is a truncated SHA-256, both using the same WebCrypto primitives and call shapes as this library. It is a single page with no framework; its source is not currently public (Tacet maintains it separately), and the footer links to a [verification page](https://tacet.ink/verify). Live product: [https://tacet.ink](https://tacet.ink).

## Install and runtime

- `npm install @tacet-ink/journal-core`, then run your script directly, e.g. `node example.mts` (since 0.3.4). Node ≥ 24.7: the dist ESM loads directly with no strip-types flag, a `.mts` file is unaffected by the package.json `type` field, and Argon2id runs on the built-in `node:crypto`, so no loader injection is needed.
- Since 0.3.0 the package ships `dist/` (tsc-emitted ESM `.js` + `.d.ts`), so browsers, Node, Deno, Bun and Workers can import it directly, no bundler and no strip-types needed (the 0.2.x "npm installs must go through a bundler" restriction is retired). A source checkout can still run `src/` directly with `node --experimental-strip-types`.
- In browsers, install hash-wasm separately and inject it as the Argon2id carrier with `setArgonLoader()` (details in the header of `src/client/argon2.ts`).

## Modules

| Module | Contents |
| --- | --- |
| `src/client/note-crypto.ts` | Two-era encryption/decryption; three wrap paths (passphrase / recovery kit / local); PIN second-factor combined key (`jr2w.`) |
| `src/client/argon2.ts` | Argon2id wrap primitives (`jr3w.`/`jr3d.`/`jr3s.` + the passphrase-normalization v3 generation `jr4w.`/`jr4d.`), PH1 v2/v3 derivation, RFC 9106 KAT, dual carrier (`node:crypto` + hash-wasm) |
| `src/client/pinlock.ts` | Local PIN-lock wrap (`jr1p.`, lock-on-open) |
| `src/client/bip39.ts` | Recovery-kit 24 words ⇄ hex64 transcription layer (BIP39, zero-dependency, written in-house) |
| `src/client/keys.ts` | Brand-prefixed localStorage namespace |
| `src/server/auth.ts` | Zero-knowledge auth core: PH1→PH2 login flow, inbound format validation, wrapped-field pairing (pair check `pickKeyPackage`). PH2 UNIQUE conflicts and session revocation are the caller's job. PH2 stored-form derivation `AuthStore.ph2Of?` (optional, 0.4.0) is the pepper injection point (uninjected = the single `sha256Hex(PH1)` lookup, unchanged) |
| `src/server/ladder.ts` | Ladder-table primitives for the passphrase-normalization v3 generation (`ph2_ladder`: look up a row by the old ph2 / migration insert via an upsert whose written value is authoritative), plus the ghost-guard lookup already wired into `loginRouteCore`; an integrating product only configures a `ladderLookup` store + migration 0011 (unconfigured = single lookup, behavior unchanged) |
| `src/server/ratelimit.ts` | Per-IP fixed-window rate limiting (one `UPSERT…RETURNING` statement; D1 counters, effective across isolates; IPv6 keys aggregated to /64 via `normalizeRateIp`; IPv4-mapped addresses map back to the dotted IPv4 key, i.e. the same /32 key as native IPv4). 0.4.1 adds a second-layer coarse bucket `normalizeRateIpCoarse` (/48 or /24) + `checkRateLadder` dual windows + `bumpRate` `opts.fallbackInMemory` in-memory fallback + `globalLoginBump` site-wide counter; the coarse-bucket and site-wide counter tables are created and garbage-collected by the caller (Tacet's maintenance job is the reference implementation); core does not create them. Since 0.11.1 rate keys are normalized by `normalizeRateIp`/`normalizeRateIpCoarse` and hashed by `rateKeyV1` into a `tr1:` form before storage (salt = optional `RATE_KEY_SALT`; **absent = domain separation only, weak against brute-force dictionaries**; the `'global'` literal is the exception) |
| `src/server/cors.ts` / `hash.ts` | Shared CORS / hash utilities (`src/server/env.ts` is the internal Env interface, not exported) |
| `src/secret/jr5s.ts` / `jr5e.ts` | Secret-family primitives (since 0.11.0): `jr5s.` one-time secret ciphertext (the /secret page's scheme B; key = external raw 32-byte S + `0x73` marker + AAD bound to the locator; canonical b64url without padding) and `jr5e.` ECDH one-way envelope (P-256 ephemeral key discarded after use + HKDF(salt = eph_pub, info = AAD) → AES-256-GCM). Subpaths `./secret/jr5s` / `./secret/jr5e` (`src/secret/util.ts` is an internal b64url helper, not exported) |

## High-level Vault API (`client/vault`, since 0.3.4)

One subpath covers the whole flow: `createVault(pass, { app })` builds a vault with zero configuration → records are encrypted/decrypted under the wrapped key → unlock on another device or recover with 24 words → derive the PH1 login credential.

- `createVault(passphrase, { app: 'myapp', recovery: true })` derives every prefix from `app`, wraps a random note key with Argon2id, and returns the `serverRecord` to upload plus an opt-in 24-word recovery kit.
- `vault.encrypt(recordId, data)` / `vault.decrypt(recordId, blob)` bind each record to `app:recordId` as AAD, so a ciphertext moved to another record fails to decrypt.
- `unlockVault(passphrase, serverRecord, cfg)` reopens the vault on another device; `recoverVault(words, wrappedRec, cfg)` reopens it from the recovery kit.
- `deriveVaultPh1(passphrase, salt)` produces the hex64 login credential your server passes to `loginRouteCore(env, store, ip, ph1)`.
- Failures throw a `VaultError` with a stable `code`; a wrong passphrase and a tampered wrap deliberately share one code, since telling them apart would create an oracle.

```ts
// example.mts
import { createVault, unlockVault, recoverVault, deriveVaultPh1, isVaultError }
  from '@tacet-ink/journal-core/client/vault';

const PASS = 'correct horse battery staple';
const cfg = { app: 'myapp', recovery: true };  // zero config: every prefix derived from app (myapp1v./myapp4w./myapp1r.…); recovery = opt-in recovery kit

// 1. Create the vault: random noteKey + Argon2id passphrase wrap. serverRecord = wrapped fields to upload; kit = recovery kit (shown only once)
const { vault, serverRecord, recovery: kit } = await createVault(PASS, cfg);

// 2. Encrypt/decrypt records: AAD binds app + recordId — a blob moved to another recordId fails with ERR_VAULT_DECRYPT
const blob = await vault.encrypt('note-1', { title: 'Today', body: 'Wrote a little.' });
console.log(blob.slice(0, 8));                         // 'myapp1v.'
console.log(await vault.decrypt('note-1', blob));      // { title: 'Today', body: 'Wrote a little.' }

// 3. Unlock on another device: passphrase + the serverRecord your server returns (same cfg)
const unlocked = await unlockVault(PASS, serverRecord, cfg);
console.log(await unlocked.decrypt('note-1', blob));   // same as above
try { await unlockVault('wrong passphrase', serverRecord, cfg); }
catch (e) { console.log(isVaultError(e, 'ERR_VAULT_WRONG_PASSPHRASE')); }  // true: WRONG_PASSPHRASE is a lookup alias; the thrown code is ERR_VAULT_WRAP_MISMATCH

// 4. Forgotten passphrase: 24-word recovery (server stores kit.wrappedRec + kit.recTokenHash; the words go only to the user to write down)
if (!kit) throw new Error('recovery kit missing');    // null when cfg does not enable recovery
console.log(kit.words.length);                         // 24
const recovered = await recoverVault(kit.words, kit.wrappedRec, cfg);
console.log(await recovered.decrypt('note-1', blob));  // same as above
const newRecord = await recovered.changePassphrase('a new passphrase');  // set a new passphrase → overwrite the stored serverRecord

// 5. Login credential: PH1 (hex64) goes on the wire, the passphrase never does; salt = fixed per-product domain salt (⚠️ see the salt-domain warnings under "Login credential (PH1)")
const ph1 = await deriveVaultPh1(PASS, new TextEncoder().encode('myapp-ph1-v1'));
console.log(ph1.length);                               // 64
// Server side of each integrating product ('@tacet-ink/journal-core/server/auth'): return loginRouteCore(env, store, ip, ph1);
```

### Zero-config prefix derivation (`resolveVaultConfig`, 0.3.4)

- **Minimal config.** With `createVault(pass, { app })` every prefix is derived deterministically from `app`: record ciphertext `<app>1v.`, write prefix `<app>4w.` / PIN `<app>4d.`, salt domain `<app>3s:`, older-generation read prefixes `<app>3w.`/`<app>3d.`/`<app>1w.`/`<app>2w.`/`<app>1s.`.
- **Recovery is opt-in.** `recovery: true` adds the recovery kit `<app>1r.` + HKDF info domain `<app>kek1`. With `recKekSalt` unspecified the zero-salt contract applies as before, **`recKekSalt` is never derived when unspecified** (a salt choice is never made silently).
- **App contract `^[A-Za-z0-9_-]+$`** (the prefix literal is an on-wire ASCII contract) applies to the **zero-config path only**: a non-conforming `app` on the zero-config path fails closed with `ERR_VAULT_CONFIG` instead of guessing. **On the explicit full-configuration path the `app` literal keeps the 0.3.3 contract with no shape check** (non-ASCII or dotted app names keep using explicit full configuration; the contract check is not widened across paths, and the explicit-path regression diff stays 0).
- **Explicit-path discrimination.** If either `argon` or `cipher` is present, it is the explicit full-configuration path: the resolver derives nothing, and the existing five hand-filled values work as before (explicit-config regression diff stays 0). In the semi-explicit state (argon group derived + explicit fields in the `legacy` object slot), derived and explicit values go through the same prefix mutual-exclusion check, e.g. `legacy: { wrap: '<app>4w.bait' }` and the derived `<app>4w.` are prefixes of each other and are rejected; ambiguous configurations are never guessed.
- **Cross-config prefix isolation is unchanged.** A wrap from the derived config does not open under an explicit config, and vice versa (`ERR_VAULT_WRAP_UNKNOWN`); `app` is the prefix contract domain.

## Login credential (PH1)

- **`derivePh1Argon(pass, saltArg?)`** defaults to the salt `PH1_V2_SALT` (`'tacet-ph1-v1'`, the Tacet instance, raw passphrase).
- ⚠️ **Fixed domain salt.** Other products may choose their own **fixed domain salt** and pass it as `saltArg`. Once chosen, the salt stays fixed per product forever (PH2 UNIQUE constraint: the same passphrase must always produce the same PH2; a per-user salt would destroy the ghost-account mechanism). Changing the salt is in-band versioning: a new salt suffix plus re-migration; never change the semantics in place.
- **PH1 v3 (passphrase-normalization generation): `derivePh1ArgonV3(pass, saltArg?)`** defaults to the salt `PH1_V3_SALT` (`'tacet-ph1-v2'`). The new salt domain separates the per-generation ph2 namespaces: with the same salt domain, v3 `'ＰＡＳＳ'` and v2-generation raw `'PASS'` would collide on the same ph2. The input goes through `normalizePassphrase` (NFKC-only; case folding is forbidden, so a case difference always yields a different ph2). The v2/legacy derivation is unchanged (raw contract for existing account credentials). Both generations' ph2 can coexist in lookups; that is the Tacet migration layer's job (closed in the v0.2.0 generation).
- ⚠️ **Salt-collision warning.** Never feed `PH1_V3_SALT` as the `saltArg` of `derivePh1Argon` (or the reverse). Feeding the v3 salt-domain value into the v2 derivation (or an integrating product carrying the same `saltArg` into both) makes an NFKC-effective passphrase and a v2 raw passphrase collide on the same ph2, mixing account spaces across generations. The v3 `saltArg` must differ from the product's v2 salt-domain value.
- **`ph1Of` (legacy, `SHA-256(pass)`) is `@deprecated`.** An unsalted SHA-256 crosses the login wire, so after a database leak, brute-forcing ph2 offline is just recomputing a fast hash; it must not be accepted as an online proof alongside the Argon2id PH1. New integrations always use `derivePh1ArgonV3` / `deriveVaultPh1` (Argon2id, fixed domain salt). The function body is unchanged (legacy platform logins and the deleteAccount proof still use it); it will be removed in a later retirement window.

## Server login wiring

- **`loginRouteCore(env, store, ip, ph1)` ships with the ladder guard built in** (v0.2.4, the fix for external review item #8, ghost accounts). On a current-value (PH2) miss it consults the `ph2_ladder` table via the optional `AuthStore.ladderLookup`: a ladder hit returns the existing account (no ghost creation); only when both miss does it call `createUser`. A ladder miss, an unconfigured lookup, or a ladder-store error (fail-open, treated as a miss) all fall through to the single-lookup behavior of ≤0.2.3; unconfigured is identical to 0.2.3.
- **Wiring.** Implement `ladderLookup` on your store (the Tacet reference: `d1AuthStore`, using `SQL_FIND_PH2_LADDER_BY_OLD` with a fail-open catch) and apply `migrations/0011-ph2-ladder.sql` (plus the 0012 index fix). The lookup never writes: inserts stay on the `rekeyWithLadder` migration path, and deletes on the integrating product's delete-account flow.
- **PH2 pepper injection (0.4.0).** The PH2 stored-value derivation is injectable via the optional `AuthStore.ph2Of?(ph1Hex) → Promise<string>`. When a product injects a peppered form (Tacet: `HMAC-SHA256(PH2_PEPPER, sha256Hex(PH1))`), `loginRouteCore` runs a dual-read migration window: the current value `ph2Of(PH1)` first (pepper-closed), then the legacy `sha256(PH1)` form + ladder guard on a miss. Ghost-account creation always takes the new form `createUser(ph2Of(PH1))`, so fresh accounts are pepper-closed at rest.
- **Uninjected (`undefined`) is byte-identical to the 0.3.x single `sha256Hex(PH1)` lookup** (sibling integrations are unaffected by design; the field is optional, so a product pinned to 0.3.5 builds unchanged).
- The opportunistic rewrite of a legacy-form hit to the new form belongs to the integrating product (this layer is write-free). If `ph2Of` throws, the error is surfaced (fail-closed, not fail-open): a missing or failed pepper read is a loud 5xx, never a silent downgrade to the un-peppered form.

## Low-level primitives

Root import (or the subpath `'@tacet-ink/journal-core/client/note-crypto'`):

```ts
import { makeKeyStore, makeHeldKey, generateNoteKey, encryptNote, decryptNote } from '@tacet-ink/journal-core';
```

Minimal roundtrip from a source checkout (imports `./src/*`):

```ts
// example.ts
import { makeHeldKey, generateNoteKey, encryptNote, decryptNote } from './src/index.ts';
import { makeKeyStore } from './src/client/keys.ts';

const cfg = {
  guestKdfPrefix: 'myapp-note-u1',
  recSaltPrefix: 'myapp-note-rec1:',
  cipherGuest: 'jr1g.',      // your own brand prefix family (guest era, opt-in)
  cipherBound: 'jr1b.',
  wrap: 'jr1w.',
  store: makeKeyStore({ brand: 'myapp' }),
};

const held = makeHeldKey();
held.set(await generateNoteKey());             // bound era: random 256-bit noteKey
const identity = { current: () => 'acct-xxxxxxxxxxxxxxxx' };

const cipher = await encryptNote(cfg, held, 'Wrote a little today.', 'noteId:n1', identity);
console.log(cipher.slice(0, 5));  // 'jr1b.' — ciphertext; nobody reads it without the key
console.log(await decryptNote(cfg, held, cipher, 'noteId:n1', identity));  // 'Wrote a little today.' — roundtrip
```

Run: `node --experimental-strip-types example.ts`

npm-installed form with the full `cfg` field set:

```ts
import { generateNoteKey, encryptNote, decryptNote, makeHeldKey,
         wrapNoteKey, unwrapNoteKey } from '@tacet-ink/journal-core/client/note-crypto';
import { makeKeyStore } from '@tacet-ink/journal-core/client/keys';
import { derivePh1Argon } from '@tacet-ink/journal-core/client/argon2';

const cfg = {
  guestKdfPrefix: 'myapp-note-u1',
  recSaltPrefix: 'myapp-note-rec1:',
  cipherGuest: 'jr1g.',      // replace with your own brand prefix family
  cipherBound: 'jr1b.',
  wrap: 'jr1w.',
  wrapLocal: 'jr1l.',       // opt-in: dedicated local-wrap prefix (unconfigured = old-form read fallback, write path retired)
  // Recovery kit, v0.2.0 generation (opt-in): dedicated wrapRec prefix jr1r. + recKekHkdf HKDF derivation
  // (info='journal-kek-rec-v1:'+recKekHkdf; recKekSalt = 16-byte hex salt domain). The two fields are one unit:
  // turn them on together (a partial configuration is refused on write with ERR_REC_CFG_PARTIAL). With both absent
  // behavior is unchanged (the legacy jr1w. + PBKDF2 + AAD 'notekey' form stays; old blobs always decrypt).
  store: makeKeyStore({ brand: 'myapp' }),
  // cipherGuest / wrapDual / wrapShare / pinLock / cipherAttach / cipherLocal: opt-in, refused when unconfigured
};

const held = makeHeldKey();
const identity = { current: () => 'acct-xxxxxxxxxxxxxxxx' };
const cipher = await encryptNote(cfg, held, 'Wrote a little today.', 'noteId:n1', identity);
```

## Share envelope (`client/argon2`, 0.3.6)

`createShareEnvelope` produces a three-part set: a one-time `shareKey`, the ciphertext of that snapshot, and a `jr3s.` wrap. ⚠️ The `shareKey` is isolated from the account master key: wrapping the master key into a share would let the recipient decrypt the whole account (a past incident in the Tacet product, since fixed). It is a stateless pure function: `shareKey` is freshly generated every time, with no module-level cache.

```ts
import { createShareEnvelope, unwrapNoteKeyShare3 } from '@tacet-ink/journal-core/client/argon2';
// createShareEnvelope is also exported from the root barrel ('@tacet-ink/journal-core')

const argon = { wrapShare3: 'jr3s.' };   // Argon3Config: wrapShare3 is opt-in (unconfigured = the share API refuses)
const env = await createShareEnvelope(cfg, argon, 'Wrote a little today.', 'noteId:n1', 'share-pass', identity);
// env = { ciphertext, wrapped, salt } — store in a shares table (salt kept outside, as hex); ciphertext uses cfg.cipherBound (held is always set on this path)
const shareKey = await unwrapNoteKeyShare3(argon, env.wrapped, 'share-pass', env.salt); // recipient side
```
