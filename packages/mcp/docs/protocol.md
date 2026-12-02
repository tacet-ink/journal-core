# tacet-secret MCP server — protocol notes

This page describes how the `@tacet-ink/journal-mcp` server speaks MCP. For setup and tool
usage, see the [README](../README.md).

## Transport

- stdio only. There is no remote transport.
- Messages are newline-delimited JSON-RPC on stdin/stdout.
- The server writes only responses to stdout. It never sends requests to the client over stdout;
  when it needs input from the person, it returns a result that asks for it (see below).
- stderr is for logs only.
- The process exits when stdin reaches EOF.
- Notifications (messages without an `id`) get no response.

## Two protocol eras

The server supports two eras of the MCP spec in one process.

### Modern (2026-07-28)

- Version discovery: `server/discover` returns `supportedVersions` (`["2026-07-28"]`),
  `capabilities`, `instructions`, and the server info in `_meta`.
- There is no handshake. Every request carries its own `_meta` with both
  `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities`
  (both required).
- Every result carries `resultType` (`"complete"` or `"input_required"`) and
  `_meta["io.modelcontextprotocol/serverInfo"]`.
- Errors:
  - unsupported protocol version: `-32022`, with `data.supported` listing the supported versions;
  - no `_meta` on a request outside a legacy session: `-32600` (the era cannot be determined);
  - `_meta` present but a required field missing: `-32602`.

### Legacy (2025-11-25)

- An `initialize` request selects legacy behavior for the rest of this stdio process.
- Flow: `initialize` → `notifications/initialized` → `tools/list` → `tools/call`.
- Version negotiation: if the client asks for a known legacy version (`2025-11-25`,
  `2025-06-18`, `2025-03-26`, `2024-11-05`, `2024-10-07`), the server uses it; otherwise it
  answers with `2025-11-25`.
- Results have no `resultType` (legacy clients treat its absence as complete).
- `initialize` with `protocolVersion` `2026-07-28` is rejected with `-32602`: the modern era
  uses per-request `_meta` or `server/discover`, not `initialize`.

## Opening the fill-in page (URL elicitation)

This applies only in the modern era, and only when the client declares
`elicitation.url` in its capabilities. In every other case `request` returns the fill-in link
directly.

1. The client calls `tools/call` for `request`.
2. The server runs the page check, creates the slot, writes the retrieve bundle, and then
   returns a result with `resultType: "input_required"`. It contains:
   - `inputRequests.fill`: an `elicitation/create` request in URL mode, pointing at the fill-in
     page;
   - `requestState`: an opaque string.
3. The client asks the person whether to open the page.
4. The client calls `tools/call` again with the same arguments, and adds at the top level of
   the params:
   - `inputResponses.fill`: the person's answer (`accept`, `decline`, or `cancel`);
   - `requestState`: echoed back unchanged. The client must not modify it; only the server
     interprets it.
5. The server checks `requestState` and finishes:
   - accept: the page was opened at the client; the result also contains the fill-in link and
     the bundle path;
   - decline or cancel: the result falls back to the fill-in link and the bundle path.

The server has no submit tool. Accepting only opens the page; it never sends a value.

### requestState integrity

`requestState` must not be forgeable or reusable. The server protects it with HMAC-SHA256:

- key: 32 random bytes, stored at `~/.tacet-secret/mcp-state.key` (mode 0600), created on
  first use;
- the MAC covers the whole state payload: the slot details (no decryption key, no token), a
  canonical digest of the original request (tool name and arguments), the principal, and the
  issue time;
- lifetime: 10 minutes;
- principal: the local user running the server.

Checks run in this order: format, MAC (unauthenticated data is not looked at further), request
digest (reusing the state for different arguments fails), principal, expiry.

## Why no SDK

The official TypeScript SDK's stable line predates the 2026-07-28 flow (top-level
`inputResponses` and `requestState` on retry). The protocol layer is therefore implemented
directly against the spec. Cryptography still comes from `@tacet-ink/journal-core`.
