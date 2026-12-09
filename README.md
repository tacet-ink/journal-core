# @tacet-ink/journal-core

[![npm](https://img.shields.io/npm/v/@tacet-ink/journal-core.svg)](https://www.npmjs.com/package/@tacet-ink/journal-core)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/tacet-ink/journal-core/blob/main/LICENSE)
[![node](https://img.shields.io/node/v/%40tacet-ink%2Fjournal-core.svg)](https://github.com/tacet-ink/journal-core/blob/main/package.json)
[![verify](https://img.shields.io/github/actions/workflow/status/tacet-ink/journal-core/verify.yml?branch=main&label=verify)](https://github.com/tacet-ink/journal-core/actions/workflows/verify.yml)

**Zero-knowledge journaling core: E2E-encrypted notes, passphrase-as-identity auth, transport & rate-limiting primitives.**
After an account is bound, the server never sees a single word: the passphrase never crosses the wire, and all key wrapping and encryption happen client-side.
This is the client/server primitive layer of [默·Tacet (tacet.ink)](https://tacet.ink), extracted from the cryptographic core shared by several sibling products and parameterized by brand prefixes.
Live demo: [tacet.ink/secret](https://tacet.ink/secret), a read-once, zero-account, end-to-end encrypted secret-sharing page built on these primitives.

繁體中文版：[README.zh-TW.md](https://github.com/tacet-ink/journal-core/blob/main/docs/README.zh-TW.md)

## Packages

| Package | What it is | npm |
| --- | --- | --- |
| `@tacet-ink/journal-core` | The zero-knowledge journaling core itself: E2E encryption, passphrase-as-identity auth, transport and rate-limiting primitives. | [npm](https://www.npmjs.com/package/@tacet-ink/journal-core) |
| `@tacet-ink/journal-cli` | The `tacet-secret` CLI: lets an agent ask a person for a password, API key, or token through a one-time link instead of the chat (request, verify, verify-site, submit, send). | [npm](https://www.npmjs.com/package/@tacet-ink/journal-cli) |
| `@tacet-ink/journal-mcp` | The `tacet-mcp` stdio MCP server (MCP name `tacet-secret`) for the same zero-knowledge flow. | [npm](https://www.npmjs.com/package/@tacet-ink/journal-mcp) |

## Quick start

1. **Install.** Requires Node ≥ 24.7 (the built-in `node:crypto` carries Argon2id, so no loader injection is needed). The package ships compiled ESM in `dist/`, so the code runs directly: no bundler, no strip-types flag.

   ```sh
   npm install @tacet-ink/journal-core
   ```

2. **Create a vault, then encrypt and decrypt records.** Save as `example.mts`, run with `node example.mts`.

   ```ts
   import { createVault, unlockVault, isVaultError } from '@tacet-ink/journal-core/client/vault';

   const PASS = 'correct horse battery staple';
   const cfg = { app: 'myapp' };  // zero config: every prefix is derived from app (myapp1v./myapp4w./…)

   // Random noteKey wrapped with Argon2id; serverRecord is the wrapped field set you upload.
   const { vault, serverRecord } = await createVault(PASS, cfg);

   // AAD binds app + recordId: a blob moved to another recordId fails with ERR_VAULT_DECRYPT.
   const blob = await vault.encrypt('note-1', { title: 'Today', body: 'Wrote a little.' });
   console.log(blob.slice(0, 8));                     // 'myapp1v.'
   console.log(await vault.decrypt('note-1', blob));  // { title: 'Today', body: 'Wrote a little.' }
   ```

3. **Open it on another device** with the passphrase plus the `serverRecord` your server hands back (same `cfg`).

   ```ts
   const unlocked = await unlockVault(PASS, serverRecord, cfg);
   console.log(await unlocked.decrypt('note-1', blob));  // same object as above

   try { await unlockVault('wrong passphrase', serverRecord, cfg); }
   catch (e) { console.log(isVaultError(e, 'ERR_VAULT_WRONG_PASSPHRASE')); }  // true: WRONG_PASSPHRASE is a lookup alias; the thrown code is ERR_VAULT_WRAP_MISMATCH
   ```

   A 24-word recovery kit is opt-in via `{ app: 'myapp', recovery: true }`; a wrong passphrase surfaces as a `VaultError`, never as garbage plaintext.

Full walkthrough (create → encrypt → unlock → recover → login credential → server wiring) and the low-level primitives: [docs/api-reference.md](https://github.com/tacet-ink/journal-core/blob/main/docs/api-reference.md). Design rationale: [docs/security-design.md](https://github.com/tacet-ink/journal-core/blob/main/docs/security-design.md).

## Security at a glance

- **Two key eras.** Before an account is bound, notes use a client-derived key `K_u = SHA-256(guestKdfPrefix ‖ identity)` (obfuscation-grade); after binding, a random 256-bit noteKey wrapped by the passphrase KEK and the recovery KEK. E2E starts at binding.
- **The passphrase never crosses the wire.** Only a client-side hash form, PH1, is sent; the server stores `PH2 = SHA-256(PH1)`.
- **In-band versioning.** Payload layout and KDF are defined by configurable version prefixes. Upgrades always add a new prefix, old prefixes keep decrypting forever, and cross-prefix calls return `null`; they never throw or downgrade.
- **Tamper-evidence.** Every AES-GCM operation binds additional authenticated data (AAD), e.g. a ciphertext to its record id, so records cannot be shuffled between notes.
- **Extractable rule.** Any key that must be wrapped is imported with `extractable=true`; KEK and guest keys are never extractable.
- **Opt-in primitives.** Unconfigured means refused, never guessed; integrations that don't use a primitive are unaffected.
- **Plaintext compatibility rail.** `allowPlaintext` is still on by default (unprefixed legacy plaintext passes through as unverified content); set it to `false` to close it. The rail is scheduled for removal.
- **Hashed rate-limit keys** (since 0.11.1), with an optional salt `RATE_KEY_SALT`; without it the hash is domain separation only.
- **Honest limits.** No third-party audit yet. Without the recovery kit, a lost passphrase cannot be recovered; that is the price of server-side zero knowledge.

Full model, limits and benchmark numbers: [docs/security-design.md](https://github.com/tacet-ink/journal-core/blob/main/docs/security-design.md).

## Documentation

| Topic | Document |
| --- | --- |
| Security design | [docs/security-design.md](https://github.com/tacet-ink/journal-core/blob/main/docs/security-design.md) |
| Version-prefix reference | [docs/prefix-reference.md](https://github.com/tacet-ink/journal-core/blob/main/docs/prefix-reference.md) |
| Usage & API walkthrough | [docs/api-reference.md](https://github.com/tacet-ink/journal-core/blob/main/docs/api-reference.md) |
| Error codes | [docs/error-codes.md](https://github.com/tacet-ink/journal-core/blob/main/docs/error-codes.md) |
| Release, operations & verification | [docs/operations.md](https://github.com/tacet-ink/journal-core/blob/main/docs/operations.md) |
| Byte-level format spec | [docs/format-spec.md](https://github.com/tacet-ink/journal-core/blob/main/docs/format-spec.md) |
| Frozen test vectors | [docs/vectors/](https://github.com/tacet-ink/journal-core/tree/main/docs/vectors) |
| Security policy | [SECURITY.md](https://github.com/tacet-ink/journal-core/blob/main/SECURITY.md) |
| Changelog | [CHANGELOG.md](https://github.com/tacet-ink/journal-core/blob/main/CHANGELOG.md) |
| Release notes | [docs/RELEASE.md](https://github.com/tacet-ink/journal-core/blob/main/docs/RELEASE.md) |
| 繁體中文 | [README.zh-TW.md](https://github.com/tacet-ink/journal-core/blob/main/docs/README.zh-TW.md) |

## License

MIT; see [LICENSE](https://github.com/tacet-ink/journal-core/blob/main/LICENSE). Security contact: security@tacet.ink; reporting process: [SECURITY.md](https://github.com/tacet-ink/journal-core/blob/main/SECURITY.md). Version history: [CHANGELOG.md](https://github.com/tacet-ink/journal-core/blob/main/CHANGELOG.md).

## Trademark

"默·Tacet" and the Tacet name and logo are not licensed under MIT; forks and derivatives must not present themselves as Tacet.
