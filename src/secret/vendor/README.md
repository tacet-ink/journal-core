# Vendored `@noble/*` runtime artifacts

This directory holds verbatim copies of the published npm artifacts of
`@noble/post-quantum`, `@noble/curves` and `@noble/hashes`, used by the
`jr6e.` request-secret primitive (`src/secret/jr6e.ts`).

## What is vendored

| Package | Version | Why |
| --- | --- | --- |
| `@noble/post-quantum` | exactly `0.8.0` | provides the X-Wing hybrid KEM `ml_kem768_x25519` (FIPS 203 ML-KEM-768 + X25519 per draft-connolly-cfrg-xwing-kem) |
| `@noble/curves` | exactly `2.5.0` | pinned dependency of `@noble/post-quantum@0.8.0` (X25519 / P-256 / curve abstractions) |
| `@noble/hashes` | exactly `2.5.0` | pinned dependency of `@noble/post-quantum@0.8.0` (SHA-3 family used by ML-KEM/HKDF) |

The versions are **exact pins**, mirroring the pinned `devDependencies` in the
root `package.json`; the transitive versions are the ones pinned by
`@noble/post-quantum@0.8.0` itself (not re-interpreted locally).

## Contents

`node_modules/@noble/<pkg>/` inside this directory contains that npm
tarball's runtime artifact set, byte-for-byte identical to the published
archive: root `*.js` modules, `*.d.ts` type declarations, `package.json`,
and `LICENSE` (MIT for all three packages). The `src/` TypeScript originals
of the upstream packages are not vendored. Because the tree keeps the
standard `node_modules/@noble/...` layout, the vendored modules resolve
their bare `@noble/...` specifiers among themselves under normal Node.js
package resolution — no source modifications were made to any file.

- `manifest.json` — generated file: SHA-256 of every vendored file as recorded
  from the upstream package. `scripts/vendor-noble.cjs` regenerates the whole
  directory from the pinned devDependencies; the crypto verify gate checks
  the vendored tree against this manifest on every run.

## Why verbatim artifacts instead of building from upstream source

The upstream packages publish compiled `.js` plus `.d.ts` artifacts; vendoring
the exact published bytes (rather than recompiling or rewriting sources)
keeps the vendored code identical to what the upstream maintainer released
and audited, keeps module resolution inside the vendored tree matching the
published package's own semantics, and keeps this repository's TypeScript
pipeline (strict checks, no build outputs in `src/`) untouched — vendored
`.d.ts` files participate in type resolution only, never in the build outputs.

## History / supply-chain record

- The X-Wing primitive implementation is taken as-is from
  `@noble/post-quantum@0.8.0` (`ml_kem768_x25519`); this repository does not
  implement or modify the combiner.
- Vendored versions were chosen at `@noble/post-quantum@0.8.0`, published
  through npm with SLSA-style provenance attestations; provenance and
  repository-tag correspondence of the vendored files were verified at
  vendoring time (per-file SHA-256 comparison against the upstream published
  archive and the upstream repository tag). See the crypto verify gate and
  `docs/format-spec.md` for the enforcement points.
- Any future upgrade means: update the exact pins in `devDependencies`, run
  `node scripts/vendor-noble.cjs`, re-execute the supply-chain checks, and
  regenerate the affected frozen vectors — never a silent version bump.
  A new request-secret version (new prefix) is how an upgrade can change
  frozen format semantics; see `docs/format-spec.md`, section 0.
