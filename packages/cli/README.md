# @tacet-ink/journal-cli (tacet-secret)

Ask someone for a password, API key, or token without the value being pasted into chat.

[繁體中文](https://github.com/tacet-ink/journal-core/blob/main/packages/cli/docs/README.zh-TW.md)

`tacet-secret request` creates a one-time fill-in slot on [tacet.ink](https://tacet.ink).
The fill-in link carries only a public key. The person opens it in a browser and types
the value there; the browser encrypts it before upload. The server only handles ciphertext.

The retrieve bundle (decryption key and retrieval token) is written to a local file
(`~/.tacet-secret/<slot_id>.retrieve.json`, chmod 600). It is never printed.

All cryptography comes from [`@tacet-ink/journal-core`](https://github.com/tacet-ink/journal-core)
(MIT, open source). This package bundles no cryptography of its own.

- How the fill-in page works: https://tacet.ink/sreq/guide/
- Using tacet.ink with AI agents: https://tacet.ink/agents

## Quick start

1. Run `tacet-secret request`. It checks the live page, then prints a fill-in link.
2. Send the fill-in link to the person who holds the value. They open it in a browser and type
   the value; the browser encrypts it before upload.
3. When they are done, open the `retrieve_link` from the bundle file
   (`~/.tacet-secret/<slot_id>.retrieve.json`) in your own browser. The value is decrypted on
   your device. The link works once.

## Install

```sh
npm i -g @tacet-ink/journal-cli
tacet-secret --help
```

Or run it without installing:

```sh
npx -y @tacet-ink/journal-cli --help
```

### Node requirement

Requires Node.js ≥ 24.7.0 (uses `node:crypto` WebCrypto and `fetch`), enforced by a
runtime version gate (since 0.12.1).

`engines` removed from `package.json`: `npm install` is not blocked on older Node, and npm
does not pick a different version. Instead, the `dist/bin.js` entry point checks
`process.versions.node` before loading the CLI. Below 24.7.0 it prints an error to
stderr (e.g. `tacet-secret requires Node.js >= 24.7.0 (current v…)`)
and exits 1.

### First run

You do not need to create `~/.tacet-secret` yourself. The first `request` creates the state
directory (700) and the bundle file (600), also under `umask 077`.

The CLI does not expand `~` inside `file:` references. Write full paths; `$HOME/…` works
because the shell expands it first. In this document, `~/.tacet-secret` names the location
of the state directory, not a reference you should type.

## Commands

| Command | What it does | Who runs it |
| --- | --- | --- |
| `request` | Main path. Checks the live page, creates a slot, prints the fill-in link (it contains no secret; send it only to the person who holds the value). The retrieve bundle goes to a local file only. | The agent |
| `verify` | Checks the live `/secret` and `/sreq` pages against `SHA256SUMS` in the public repo. Prints, per page, the live sha256, the published sha256, and the verdict. | Anyone |
| `submit` | Delivers the contents of a file into a slot. Off by default: a person must confirm the slot id at a terminal (TTY). | A person (or CI, explicitly) |
| `send` | The reverse direction: turns local text into a one-time /secret link. The text comes from stdin, a whitelisted file, or a whitelisted env var; never from the command line. The link **is the key** (`#k=` fragment): hand it over like a password. | A person (agents: see [send: the link is the key](#send-the-link-is-the-key)) |
| `verify-site` | Compares every file the live site serves against the latest entry of the public deployment log. | Anyone |

Values never return to the model's context:

- Input is a reference, not a value: `env:NAME` or `file:PATH`. Only the reference text appears
  on the command line and in context.
- Output is "Retrieve link written to \<path\>". stdout never contains the token, the decryption key, or plaintext.
- References go through a whitelist (see [References and whitelist](#references-and-whitelist)).

## Usage

```sh
# Main path: check the page, then open a slot (default 7d). stdout shows the fill-in link.
tacet-secret request

# Annual tier (unlocks the 14d TTL). The token is passed by reference, never on the command line.
# Token shape: 43 characters of base64url, no padding. A bad shape is rejected before any
# network call (exit 4). file: references are read with zero trimming, so write the token
# file with printf '%s' (no trailing newline).
tacet-secret request --annual --annual-token env:TACET_SECRET_ANNUAL_TOKEN --ttl 14d

# Check the site yourself (against live; --base/--sums can point at a local copy or mirror)
tacet-secret verify

# Delivery (off by default): run by a person at a terminal; the CLI asks for the slot id.
# The content file must be whitelisted and must not be under ~/.tacet-secret.
tacet-secret submit '<fill-in link>' file:$HOME/secrets/payload.txt

# One-time secret (reverse direction). The value never goes on the command line:
# stdin, --file PATH (whitelisted), or --env NAME (whitelisted; default prefix TACET_SECRET_).
pbpaste | tacet-secret send                     # default TTL: 1 day (--ttl 1|3|7)
tacet-secret send --file "$HOME/secrets/payload.txt"
tacet-secret send --env TACET_SECRET_TOKEN

# The link is the key. By default it goes to stdout; pipe it somewhere only you see.
# --copy puts it on the system clipboard and prints only a summary (no link on stdout).
# --out writes it to a whitelisted file (600) and prints only a summary.
# Scripts (no TTY): add --yes. Without a TTY and without --yes, send refuses (exit 3).
pbpaste | tacet-secret send | pbcopy
pbpaste | tacet-secret send --copy
tacet-secret send --env TACET_SECRET_TOKEN --yes

# Deployment check: live site vs. the latest public deployment log entry (exit codes below)
tacet-secret verify-site

# Optional self-check: runs the core known-answer and negative test vectors
tacet-secret --self-test
```

### Options

| Flag | Applies to | Description |
| --- | --- | --- |
| `--ttl 10m\|1h\|3d\|7d\|14d` | request | Slot lifetime. Default 7d. 14d is annual only. |
| `--annual` | request | Annual tier (unlocks 14d; needs `--annual-token`). |
| `--annual-token env:NAME\|file:PATH` | request | Reference to the annual token (whitelisted). 43-character base64url; the shape is checked before any network call. `file:` references are read with zero trimming. |
| `--out file:PATH\|PATH` | request | Retrieve bundle path (whitelisted). Default `~/.tacet-secret/<slot_id>.retrieve.json`. Never overwrites an existing file. |
| `--base URL` | request, verify, submit, send | Site base. Default `https://tacet.ink`. Can point at a local stub. |
| `--sums URL\|PATH` | request, verify | Source of truth for `SHA256SUMS`. Default: the raw `SHA256SUMS` on `main` in the public [one-time-secret](https://github.com/tacet-ink/one-time-secret) repo. Also accepts a local path. |
| `--json` | request, verify, verify-site | Adds machine-readable JSON to stdout (metadata only; never a secret value). |
| `--url URL` | verify-site | Live site base. Default `https://tacet.ink`. |
| `--log URL` | verify-site | Raw URL of the deployment log. Default: `deploy-log.jsonl` on `main` in the public deploy-log repo. |
| `--confirm-input <slot_id>` | submit | For CI/tests: gives the confirmation as an argument. Requires `--allow-non-tty`. |
| `--allow-non-tty` | submit | Skips the TTY requirement. Still requires an explicit `--confirm-input`. |
| `--file PATH` | send | Read the secret from a whitelisted file (see [References and whitelist](#references-and-whitelist)). The value never appears in argv. |
| `--env NAME` | send | Read the secret from a whitelisted env var. Default whitelist: names prefixed `TACET_SECRET_`; `TACET_SECRET_ENV_WHITELIST` (colon-separated) replaces it. |
| `--ttl 1\|3\|7` | send | Link lifetime in days. Default 1 (the web page at tacet.ink/secret defaults to 7). Anything else is refused before any network call. |
| `--copy` | send | Write the link to the system clipboard (pbcopy / wl-copy / xclip / clip.exe) and print only a summary; the link never reaches stdout. If no clipboard tool exists, send errors out; it never falls back to printing. |
| `--out PATH` | send | Write the link to a whitelisted file (chmod 600, never overwrites) and print only a summary. |
| `--yes` | send | Skip the TTY confirmation (for scripts). Without a TTY, `send` refuses (exit 3) unless `--yes` is given. |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | OK |
| 1 | Execution failure (page check failed / API error / verify MISMATCH / 404 not fillable / timeout) |
| 2 | Usage error (argument shape / unknown flag / invalid TTL) |
| 3 | `submit` refused (stdin is not a TTY) or `send` refused (no TTY to confirm at, and no `--yes`); nothing was sent |
| 4 | Reference or whitelist refusal (the value never leaks; includes `--out` outside the whitelist or already existing) |
| 5 | Confirmation declined: `submit` (input was not the slot id) or `send` (answer was not `yes`) |

`verify-site` uses its own 0/1/2 codes (see [Deployment verification](#deployment-verification-verify-site)).
Usage errors there are also 2.

### v2 (h=) fill-in links

journal-cli 0.14.0 adds jr6e. read support: `--self-test` replays the jr6e KAT and negative vectors through the real core modules.
`submit` refuses fill-in links in the v2 (h=) form with a clear message (exit 2); fill those in the browser on the /sreq page.
Older versions refuse h=-only links as invalid form (the v1 form check requires p=); a link carrying both p= and h= parses as a v1 request on older versions, and the jr6e. request-format check is the second line of defense.

## Security design

### Page check before any link

Before any API call, `request` runs three steps:

1. Fetch the live `/sreq` page (`verify` also fetches `/secret`).
2. Compute its sha256 (with `@tacet-ink/journal-core`).
3. Compare it with `SHA256SUMS` in the public repo.

Any mismatch, an unreachable page, or a missing entry means: stop, report, and hand out
nothing (exit 1; zero API calls; no slot created). `verify` is the same check, made for
people to run themselves.

### References and whitelist

`env:` and `file:` references and `--out` all go through the whitelist. A refusal is exit 4,
and the value is never shown.

- `file:`: after `realpath`, the path must be inside a whitelisted directory (bounded by the
  path separator) or equal a whitelisted file. Directories, devices, missing files, and
  non-UTF-8 content are refused.
- Reserved files are refused for reading even if whitelisted: anything under
  `~/.tacet-secret/` (the state directory) and any file whose name ends in `.retrieve.json`
  (case-insensitive). The error is the same whether or not the path exists.
  Limits of this rule: a custom `--out` name that does not end in `.retrieve.json` is not
  covered; hard links are not resolved by `realpath`; symlinks are judged by their target.
  Anyone who can place files at other paths is already in the same trust domain.
- `env:`: the variable name must be whitelisted. If `TACET_SECRET_ENV_WHITELIST` is set
  (comma-separated), it is the only list. Otherwise the default rule allows names that start
  with `TACET_SECRET_`. A missing or empty value is refused.
- Whitelist sources (merged): the built-in `~/.tacet-secret/` (state directory; reading files
  there is refused, see above); `TACET_SECRET_WHITELIST` (`:`-separated paths);
  `~/.tacet-secret/whitelist` (one path per line, `#` comments).
- Honest note: the whitelist is set by the operator, in the agent's launch environment or the
  state file. It is not something the CLI can enforce against the operator: any env variable
  the agent can set, it can also read. What the whitelist does is keep references in a small,
  auditable set, so the model's context only ever contains reference text, never values.

### Submit is off by default

`submit` puts a human confirmation before any API call:

- Not a TTY (agent subprocess, CI without explicit flags): refused immediately (exit 3; zero
  API calls; zero retries).
- TTY: prints a summary (slot id, purpose, source reference, byte count; zero content) and
  asks you to type the slot id. A mismatch aborts (exit 5).
- In CI: `--allow-non-tty --confirm-input <slot_id>`. The confirmation then lives in the
  pipeline definition, not in a tool default.
- Delivery is write-once. A slot that is already filled, expired, or missing returns 404, and
  the three cases cannot be told apart. There are zero retries; under write-once semantics a
  retry only causes confusion.

### send: the link is the key

`send` is the reverse direction of `request`: you hold the value, someone else needs it. It
creates a one-time [tacet.ink/secret](https://tacet.ink/secret) link. Three properties matter:

- **The link is the key.** The `#k=` fragment holds the decryption key; the server stores only
  ciphertext and never sees the key or the plaintext. Treat the full link like a password:
  whoever holds it holds the secret until it is opened or expires.
- **The value never touches argv.** Input comes from stdin (`pbpaste | tacet-secret send`), a
  whitelisted file (`--file`), or a whitelisted env var (`--env`). Positional arguments are
  refused (exit 2); `ps` and shell history are not places for secrets.
- **stdout discipline.** The TTY confirmation shows only the character count and the TTL, never
  the content. `--copy` and `--out` print a summary with no link at all; that is the mode an
  agent running `send` on your behalf should use, so the key never enters its context. The
  default mode prints the link to stdout; that is for a person at a terminal.

Limits, stated plainly: the server caps the plaintext at 512 characters (longer input is
refused before upload, with the character count); creation is rate-limited per IP (2/min,
20/day; a 429 explains itself and is never retried); shared daily caps per network and for the whole site can also refuse creation;
the link dies on first open (read-once) and at the TTL, whichever comes first.

Version note: the MCP server (`@tacet-ink/journal-mcp`) intentionally pins
`@tacet-ink/journal-cli` to `^0.12.x`. The MCP surface does not expose `send`, so CLI 0.13.0+
is not (and should not be) a dependency of it. To use `send`, run
`npx -y @tacet-ink/journal-cli@0.13.0 send`, or install the CLI globally with
`npm i -g @tacet-ink/journal-cli@0.13.0`.

### Retrieve bundle

After a successful `request`, the retrieve link (decryption key in the `#k=` fragment and the
retrieval token in `&t=`) is written only to a whitelisted JSON file
(`~/.tacet-secret/<slot_id>.retrieve.json`, chmod 600; state directory 700; an existing file
is never overwritten). stdout only says "Retrieve link written to \<path\>". The link and token are never
printed.

## Deployment verification (verify-site)

`tacet-secret verify-site` lets anyone check: is every file the live site serves right now
the latest version the operator recorded in the public deployment log? It only sends GET
requests and writes no files.

```sh
tacet-secret verify-site                                        # default: https://tacet.ink + public log
tacet-secret verify-site --url https://tacet.ink --json         # add machine-readable JSON
tacet-secret verify-site --log https://<mirror>/deploy-log.jsonl   # log mirror (manifests resolve relative to it)
```

| Flag | Description |
| --- | --- |
| `--url URL` | Live site base (default `https://tacet.ink`; http/https, no query or fragment). |
| `--log URL` | Raw URL of the log (default `https://raw.githubusercontent.com/tacet-ink/deploy-log/main/deploy-log.jsonl`; http/https). |
| `--json` | Adds machine-readable JSON to stdout (verdict, mismatches, redirect_skip, network_errors, chain_errors). |

What it does:

1. Fetches `deploy-log.jsonl` (schema `tacet-deploy-log/v1`, append-only; each deployment is
   recorded before it goes live). Checks the whole chain (`seq` runs 1..n with no gaps,
   schema, type, manifest path shape). The last line is the latest entry.
2. If the latest entry has `type=correction`, the operator has already recorded a mismatch.
   It prints the correction (observed_at, references_seq, mismatches), does not probe the live
   site, and exits 1: the latest known state is a mismatch.
3. For `deploy` and `baseline` entries: fetches the entry's `manifest` (resolved relative to
   the log URL). The manifest's byte sha256 must equal the entry's `manifest_sha256`. The quick
   check values in the entry (`rb_hash`, `index_html`, `csp_header`, …) must match the manifest.
4. Per file: takes `manifest.files`, skipping `_headers` and `_redirects`. Candidate URLs, in
   order: the path, the path without `.html`, without `index.html` (keeping the trailing
   slash), then without the trailing slash. Each is fetched once without following redirects;
   the first "200 and sha256 matches" passes.
5. CSP: GETs `<url>/privacy`, takes the last `content-security-policy` value, trims it, hashes
   it, and compares it with the manifest's `csp_header.value_sha256`. If the manifest records
   no CSP, the live site must have none either.

The last line of output is always one of four markers:
`VERIFY-SITE-OK (<n> compared / <k> redirect-skip / seq <s>)` (the count includes the CSP
check), `VERIFY-SITE-MISMATCH (…)` (preceded by one `✗` line per file),
`VERIFY-SITE-CORRECTION (…)`, or `VERIFY-SITE-NETWORK (…)`.

Exit codes for this command:

| Code | Meaning |
| --- | --- |
| 0 | All match: the chain is intact, and every live file and the CSP match the latest manifest |
| 1 | Mismatch: a file or the CSP differs / the chain is broken / the latest entry is a correction / the log is malformed (log or manifest returned 200 but cannot be parsed, schema mismatch, empty log) |
| 2 | Network or fetch error: log or manifest unreachable, live site returned 401/403/5xx, timeout, connection refused, or the CSP probe (`/privacy`) failed. Usage errors (unknown flag, positional argument, bad URL) are also 2 |

When mismatches and fetch errors occur together, the result is 1. A mismatch is a confirmed
finding; fetch errors are still listed.

### Honest limits (verify-site)

- The log is written by the operator. This command proves "the live site equals what the
  operator publicly recorded", not that the recorded version is harmless. The log and the site
  have the same operator, so it catches replacement outside the record (a compromised host or
  CDN, an unrecorded deployment), not a version the operator recorded and deployed. That is a
  job for source review and reproducible builds.
- The tool only judges the copies it fetched itself. If a server sends different content to
  specific users, this command cannot see it.
- No retries. Each candidate URL is fetched once; a temporary CDN error gives exit 2. Running
  the command again is the retry.
- Redirects are found by 3xx probing. Redirects are not followed. A file where no candidate
  returns 200 and some candidate returns a 3xx pointing outside that file's candidate set (for
  example `/landing.html` → `/`) is listed as `redirect-skip`, not judged red. The deploy-side
  check only skips sources listed in `_redirects`; this command cannot read `_redirects`
  (platform files are not served), so its rule is looser. If the skip count looks unusual,
  review it by hand. A 3xx to another candidate of the same file (the platform normalizing
  `x.html` to `x`) is not a redirect source: that file must still return 200 at some
  candidate; a 404 at the pretty URL is a mismatch, a 5xx is a fetch error.
- `_headers` and `_redirects` are not compared: they are not served as files. The CSP from
  `_headers` is covered by the next point instead.
- CSP is checked via `/privacy` only: the last `content-security-policy` header of the
  `/privacy` response. Headers on other paths are not compared.

## Honest limits (read this)

1. **The tool only verifies the copy it fetched.** The page check covers the bytes the CLI
   fetched locally. If a server sends different content to a specific browser (targeted
   man-in-the-middle, DNS poisoning), this tool cannot detect it. It catches site-wide
   replacement (the whole site or the whole repo swapped), not targeted spoofing.
2. **The top-level pages ship no SRI.** The top-level HTML of `/sreq` and `/secret` has no
   usable Subresource Integrity chain. Scripts loaded inside the page are not covered by the
   page hash; the hash covers only the top-level file's bytes.
3. **The trust anchor is the public GitHub repo.** The page check compares against
   `SHA256SUMS` in `github.com/tacet-ink/one-time-secret`. The chain of trust ends at the
   security of that repo and its platform account. The CLI cannot tell whether the repo
   itself was compromised.
4. **The confirmation code is a matching fingerprint, not an authorization.** On success,
   `submit` prints `conf_code`: 4 hex characters from the start of
   sha256(ephemeral public key ‖ slot nonce). It lets the receiver check which copy arrived.
   It does not prove the content is legitimate, and it is not a retrieval credential (that is
   the single-use token).
5. **The value does pass through CLI process memory.** After `submit` reads the value from a
   whitelisted reference, it sits in the CLI process memory until delivery. The CLI cannot
   change the fact that the value may already have been in an agent's or model's context.
6. **Fresh ephemeral key per run.** Each `submit` creates a new ephemeral key pair, discarded
   from memory afterwards, and draws a fresh random IV. The slot id is bound into the
   encryption as additional authenticated data (AAD), so a delivered payload cannot be
   replayed into a different slot.
7. **Anyone with the fill-in link can fill the slot.** The link holds no secret, but whoever
   has it can put a value into the slot, and only the first fill counts. Send it only to the
   person you mean, and check what you receive.
8. **The retrieve bundle is a local file.** It is chmod 600 and never printed, but any process
   running as your user, including the agent itself, can read it.

## How this differs

This CLI checks the live page against the public `SHA256SUMS` before it hands out a link
(verify before deliver). On a mismatch it stops and hands out nothing. Similar one-time-link
tools hand out a link first and leave it to the user to check whether the page or the repo
was replaced.

## Development

From the repo root:

```sh
npm ci                                       # workspaces link packages/*
npm run build                                # core dist (imported by the CLI)
npm run build -w @tacet-ink/journal-cli
node packages/cli/dist/bin.js --help         # or: node_modules/.bin/tacet-secret --help
```

Tests:

```sh
npm run typecheck -w @tacet-ink/journal-cli   # tsc, zero errors
npm run build -w @tacet-ink/journal-cli
npm run verify -w @tacet-ink/journal-cli      # unit gate
npm run e2e -w @tacet-ink/journal-cli         # hermetic end-to-end (local stub + real PTY; no external network)
```

The e2e run is hermetic: a local `/sreq` stub (`scripts/lib/devstack-stub.cjs`), a temporary
HOME, and a re-exec under a real PTY (`scripts/lib/pty-run.py`), so the submit confirmation
goes through real TTY stdin. Some sandboxes block subprocess traffic to loopback ports, so the
network-facing cases run in-process (fetch to the stub in the same process) and the offline
cases run as subprocesses. Together they cover the full set. Checking the live site
(`tacet-secret verify` against `https://tacet.ink`) is not part of the hermetic e2e; its
result changes over time.

Release tags for packages in this repo use the form `<name>-v<version>` (for example
`journal-cli-v0.1.0`). Package names must not start with `v`, to avoid tag collisions. The
root package (journal-core) keeps the single-package `v*` form.

### Repository layout

```
src/bin.ts      entry point: runtime Node version gate, then loads the CLI
src/nodever.ts  Node version comparison used by the gate
src/cli.ts      argument parsing and exit-code discipline
src/n3.ts       page check (fetch, sha256, compare) and SHA256SUMS parsing
src/net.ts      fetch helper (timeout and size cap; no retries, no cache)
src/refs.ts     env:/file: references and the whitelist
src/request.ts  request command (main path)
src/verify.ts   verify command (per-page report)
src/site.ts     verify-site command (deployment log → live per-file check + CSP)
src/submit.ts   submit command (human confirmation + delivery)
src/state.ts    retrieve bundle (600/700; never overwrites)
src/selftest.ts --self-test (core test vectors)
scripts/verify-cli.ts          unit gate
scripts/e2e-cli.cjs            hermetic end-to-end tests
scripts/lib/devstack-stub.cjs  /sreq site stub
scripts/lib/site-fixture.ts    verify-site hermetic fixtures (separate log root and live root)
scripts/lib/pty-run.py         real PTY driver
```

## License

MIT
