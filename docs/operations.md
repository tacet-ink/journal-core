# Release, operations & verification

How the package ships, how the monorepo is laid out, how releases are tagged, and how to run the verify gate. The step-by-step publish flow is in [docs/RELEASE.md](https://github.com/tacet-ink/journal-core/blob/main/docs/RELEASE.md).

## Shipping model

- **Since 0.3.0:** `dist/` holds tsc-emitted ESM `.js` + `.d.ts`, and every `exports` subpath points into `dist/`.
- **Since 0.3.4 the tarball is dist-only:** the `files` whitelist is exactly `dist` / `docs` / `migrations` / README / LICENSE. `src/` and `scripts/` no longer ship; the verify gate and the vector generator live in the repo tree and are run from a source clone.
- **Auditing / reading the source:** browse `src/` on GitHub alongside the [format spec](https://github.com/tacet-ink/journal-core/blob/main/docs/format-spec.md) and the [test vectors](https://github.com/tacet-ink/journal-core/tree/main/docs/vectors) (`docs/` still ships in the package, including these documents).
- **Zero runtime dependencies** in product code (WebCrypto primitives only); devDependencies are gate-only (typescript, the @scure/bip39 cross-check, workers types).

## Monorepo packages (since 0.11.0)

npm workspaces `packages/*`:

- **`packages/cli`** is a local CLI for requesting secrets: `tacet-secret request / verify / verify-site / submit`. The CLI verifies before it delivers; references go through a whitelist; submitting is off by default; values never return to the model's context.
- **`packages/mcp`** is a stdio MCP server: `request` posts a link as the main path, with URL elicitation as an enhancement; `verify` checks the live `/secret` and `/sreq` pages against the public `SHA256SUMS`; no remote MCP. Its `mcpName` is `io.github.tacet-ink/tacet-secret`, the official MCP Registry name (the `name` in `server.json` is always the same). It also carries a Claude plugin bundle (`.claude-plugin/` + `skills/`).
- **Both packages are on public npm** (first releases: cli 0.12.0 / mcp 0.11.1; they were `private: true` during the scaffold phase). The publish flow, tag reconciliation and maintainer steps are in [docs/RELEASE.md](https://github.com/tacet-ink/journal-core/blob/main/docs/RELEASE.md).
- **Encryption always imports this package**; the CLI and MCP packages never ship their own crypto implementation.

## Publish tag rules

The tag scheme for multi-package releases (`<name>-v<version>`, package names must not start with `v`, and the root package keeps the plain single-package `v*` form) is specified in [docs/RELEASE.md](https://github.com/tacet-ink/journal-core/blob/main/docs/RELEASE.md), the source of record; this document does not repeat it.

## Running from a source clone

```sh
git clone https://github.com/tacet-ink/journal-core.git && cd journal-core
npm ci --ignore-scripts
npm run verify   # full assertion suite (750 at the time of writing), all green, against the real modules (no mocks)
```

The verify gate needs this repo checkout; since 0.3.4 the published package is dist-only (no gate, no `src/`, no `scripts/`). A source checkout can also run `src/` directly with `node --experimental-strip-types`.

## Verification

`npm run verify` runs the full assertion suite (750 assertions at the time of writing) against the real modules, not mirrors or mocks; the rate limiter's single `UPSERT…RETURNING` statement runs on real SQLite. What it covers:

- **Core crypto:** roundtrips, AAD anti-shuffle, extractability, era isolation, cross-prefix family isolation, payload tampering, RFC 9106 KAT, a 200-vector BIP39 cross-check against @scure/bip39.
- **Server side:** `inboundCipher` / `validWrappedKey` / `pickKeyPackage` / `checkRate` / `timingSafeEq`, plus every pinlock function.
- **Prefix generations:** passphrase-normalization v3 (`normalizePassphrase` / `jr4w.` / `jr4d.` / PH1 v3 salt-domain separation + old-contract vectors); the local-wrap prefix (`wrapLocal` = `jr1l.` opt-in + read-old-write-new self-heal); the recovery-kit prefix and HKDF generation (`wrapRec` = `jr1r.` + `recKekHkdf` opt-in + read-old-write-new dual try + KAT).
- **Login:** the `loginRouteCore` ladder guard (external review item #8, ghost accounts: current miss → ladder → a ghost only when both miss; seven scenarios driven on real `node:sqlite` + a copied-tree poisoning case that removes the wiring); the ladder table and salt re-fetch (`ph2_ladder` primitives / authoritative-upsert behavior / `unwrapNoteKeyDual4WithSalt`).
- **Poisoning and frozen evidence:** the resident poisoning matrix (mutated copies of the tree under `/tmp` are re-run, so the poisoning evidence is rebuilt on every run); frozen KAT vectors (HKDF info-domain generation separation + four v3/raw entry-contract blobs); the wrap-prefix fast check (wrong-prefix probes skip the KDF: five entry points + a timing cap + a count anchor).
- **Supply chain and packaging:** the CI supply-chain controls (`npm ci --ignore-scripts` + a dependabot runner split via `fromJSON` + script stripping + review-finding anchors + direct URL passing; the workflow anchors live in `.github`, which is always present in the repo tree, so all four checks run; the in-package SKIP control section retired with the 0.3.4 dist-only slim-down, since the published package carries no gate); release-tarball governance (the pack whitelist ships no internal helper scripts).
- **Docs and high-level APIs:** format spec + test vectors (presence / byte shape / field names against the spec / frozen KAT verbatim against the gate); the high-level Vault API (three roundtrip forms / unlocking with new and old prefixes / upgrade / passphrase change / recovery / `VaultError` poisoning / carrier override + Worker fallback chain / vendored twin); the share envelope API (`createShareEnvelope`: one-time `shareKey` isolated from the master key + the `jr3s.` wrap triple + a stateless pure-function poisoning anchor).

## Notes

- **Shipped `node_modules` state.** In this repo, `@scure/bip39` / `@noble/hashes` are completed (symlinks plus vendored copies) by the gate's vendor-repair step (`scripts/prepare-core-pkg.cjs`, run after a plain `npm ci`). The result is equivalent to the devDependencies install state. Provenance note: a non-pristine install shape in a working tree comes from this mechanism, not from manual tampering; to reproduce, run a plain `npm ci` and then the prepare step, and the tree converges.
- **Argon2id dual carrier.** Node uses `node:crypto` (native since Node 24.7); browsers use hash-wasm (wasm embedded). Both match the RFC 9106 standard vectors bit for bit. With no carrier available the call throws; there is never a fallback.
- **BIP39** is implemented in-house with zero dependencies and cross-checked both ways against @scure/bip39 on 200 vectors (only the entropy ↔ words transcription layer; its seed derivation is not used).
- **Local commit-hygiene hook.** After cloning, run `git config core.hooksPath githooks` in the working tree. The pre-commit hook rejects commits that introduce internal tracking ids or machine paths (setup steps: [docs/RELEASE.md](https://github.com/tacet-ink/journal-core/blob/main/docs/RELEASE.md) §7).
