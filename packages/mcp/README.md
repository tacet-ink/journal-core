# @tacet-ink/journal-mcp (tacet-secret)

Ask for passwords, API keys and tokens without pasting values into chat. Zero-knowledge, stdio only.

[繁體中文](https://github.com/tacet-ink/journal-core/blob/main/packages/mcp/docs/README.zh-TW.md)

An MCP stdio server with two tools:

- `request` creates a one-time fill-in slot on [tacet.ink](https://tacet.ink) and returns a
  fill-in link. The link carries only a public key. The person types the value into the page,
  and the browser encrypts it before upload.
- `verify` checks the live `/secret` and `/sreq` pages against the public `SHA256SUMS`.

It runs on the same building blocks as the CLI
([`@tacet-ink/journal-cli`](https://www.npmjs.com/package/@tacet-ink/journal-cli)): the page
check, references and whitelist, the retrieve bundle, and the request logic. All cryptography
comes from [`@tacet-ink/journal-core`](https://github.com/tacet-ink/journal-core) (MIT, open
source).

There is no `submit` tool: this server never sends a value. The person who holds the value
types it into the fill-in page in their browser. They can also use the CLI's `submit` instead
(off by default; needs confirmation at a terminal).

- How the fill-in page works: https://tacet.ink/sreq/guide/
- Using tacet.ink with AI agents: https://tacet.ink/agents

## Quick start

1. Add the server to your client (see Client setup below).
2. Ask your agent to request the secret. It calls `request`, which checks the live page and
   returns a fill-in link. Send the link to the person who holds the value; they type it in
   their browser.
3. When they are done, open the `retrieve_link` from the bundle file (its path is in the tool
   result) in your own browser. The value is decrypted on your device. The link works once.

## Client setup

Requires Node.js ≥ 24.7.0. The server is started with `npx`; nothing else to install.

### Any MCP client (JSON config)

```json
{
  "mcpServers": {
    "tacet-secret": {
      "command": "npx",
      "args": ["-y", "@tacet-ink/journal-mcp@0.12.0"]
    }
  }
}
```

### Claude Code

```sh
claude mcp add tacet-secret -- npx -y @tacet-ink/journal-mcp@0.12.0
```

### Cursor

Put the same `mcpServers` block from above in `~/.cursor/mcp.json` (every project) or
`.cursor/mcp.json` in the project root (this project only). Cursor starts the server with `npx`
when it launches.

### Claude Code plugin

This package is also a Claude Code plugin:

```
.claude-plugin/plugin.json    plugin manifest (name, version, description)
.mcp.json                     MCP server config: npx pinned to this package's exact version (0.12.0)
skills/tacet-secret/SKILL.md  usage guide for the model
```

The plugin always starts the published, version-pinned package through `npx`; the repo tree
has no `dist/`. To check the plugin shape: `claude plugin validate --strict packages/mcp`.

### Run it directly

```sh
npx -y @tacet-ink/journal-mcp@0.12.0
# stdin/stdout: newline-delimited JSON-RPC; stderr: logs
```

## Tools

### `request`

Creates a fill-in slot and hands back the fill-in link. Same behavior as `tacet-secret request`
in the CLI.

| Argument | Description |
| --- | --- |
| `ttl` | Slot lifetime: `10m`, `1h`, `3d`, `7d` (default), or `14d` (annual only). |
| `annual` | Annual tier (required for `14d`; needs `annual_token_ref`). |
| `annual_token_ref` | Reference to the annual token: `env:NAME` or `file:PATH`. |
| `out` | Where to write the retrieve bundle: `PATH` or `file:PATH` (whitelisted; default is the state directory). |
| `base` | Site base (default `https://tacet.ink`). |
| `sums` | `SHA256SUMS` source, URL or local path (default: the public repo's `SHA256SUMS` on `main`). |

Steps, in order:

1. Annual tier only: resolve `annual_token_ref` (`env:` or `file:` reference, whitelisted; the
   tool's own state files are always refused, even if whitelisted; the value never enters the
   conversation). A token that is not 43 characters of base64url is rejected here, before any
   network call.
2. Page check: fetch the live `/sreq` page and the public `SHA256SUMS`, and compare. On a
   mismatch, stop: no link, no slot, zero API calls.
3. Check the `out` path against the whitelist before creating anything (no slot is used up).
4. Create the slot.
5. Write the retrieve bundle (decryption key and retrieval token) to the local path, chmod 600.
   It never enters the conversation.
6. Deliver:

| Client | Delivery |
| --- | --- |
| Declares MCP URL elicitation (modern protocol) | The client asks the person to consent to opening the fill-in page. Accept: the page opens at the client, and the link is returned too. Decline or cancel: falls back to the fill-in link. |
| Everything else | The fill-in link and the bundle path are returned. Paste the link to the person. |

The fill-in link is the default path. URL elicitation is an optional enhancement.

### `verify`

Same as `tacet-secret verify` in the CLI: checks `/secret` and `/sreq` against `SHA256SUMS` and
reports, per page, the live sha256, the published sha256, and the verdict. Arguments: `base`,
`sums`.

A MISMATCH is a verdict, not a tool error (`isError` is always false).

### v2 (h=) fill-in links

journal-mcp 0.12.0 adds jr6e. read support (its verify gate replays the jr6e KAT through the journal-cli self-test runner).
The `request` tool creates v1 (p=) requests only: if a server returns a fill-in link in the v2 (h=) form, the tool stops with an error and hands out nothing.
Older versions also create v1 (p=) requests only.

## Why stdio only

There is no remote transport. A remote server would have to handle keys or values on the server
side, which breaks zero-knowledge. With stdio, identity stays the local user who started the
process.

## Protocol

stdio only: newline-delimited JSON-RPC on stdin/stdout; stderr is used for logs only. The
server supports two protocol eras: the modern flow (spec 2026-07-28) and the legacy
`initialize` flow (2025-11-25). Details:
[docs/protocol.md](https://github.com/tacet-ink/journal-core/blob/main/packages/mcp/docs/protocol.md).

## Honest limits

1. **The tool only verifies the copy it fetched.** The page check covers the bytes this server
   fetched locally. If a server sends different content to a specific browser (targeted
   man-in-the-middle, DNS poisoning), this tool cannot detect it. It catches site-wide
   replacement, not targeted spoofing.
2. **The top-level pages ship no SRI.** The top-level HTML of `/sreq` and `/secret` has no
   usable Subresource Integrity chain. Scripts loaded inside the page are not covered by the
   page hash.
3. **The trust anchor is the public GitHub repo.** The page check compares against the public
   repo's `SHA256SUMS`. If that repo itself is changed (for example, a modified `SHA256SUMS`),
   this tool cannot tell.
4. **Anyone with the fill-in link can fill the slot.** The link holds no secret, but whoever
   has it can put a value into the slot, and only the first fill counts. Send it only to the
   person you mean, and check what you receive.
5. **The retrieve bundle is a local file.** It is chmod 600 and never printed, but any process
   running as your user, including the agent itself, can read it.

Also: **URL elicitation support depends on the client.** Few clients support it today. Without
it, the fill-in link is the default path and nothing is lost; opening the page is a
convenience.

## Development

From the repo root:

```sh
npm ci
npm run build                                 # core dist
npm run build -w @tacet-ink/journal-cli       # the server imports the CLI's building blocks
npm run typecheck -w @tacet-ink/journal-mcp   # tsc, zero errors
npm run build -w @tacet-ink/journal-mcp
npm run verify -w @tacet-ink/journal-mcp      # unit gate
npm run e2e -w @tacet-ink/journal-mcp         # stdio end-to-end
node packages/mcp/dist/server.js              # run from source
```

Release tags for packages in this repo use the form `<name>-v<version>` (for example
`journal-mcp-v0.1.0`). Package names must not start with `v`, to avoid tag collisions. The root
package (journal-core) keeps the single-package `v*` form.

## License

MIT
