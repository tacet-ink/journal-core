---
name: tacet-secret
description: Use when someone needs to hand you a password, API key, or token, or when you need to hand a secret to someone. Do not let the value be pasted into the chat. Call the tacet-secret request tool to open a zero-knowledge fill-in slot (the fill-in link contains no secret, only a public key; send it only to the person who holds the value. The live /sreq page is checked against the public SHA256SUMS first.) To give a secret to someone, see the Sending section (it goes through the CLI, never through your context). 觸發詞：索取密碼／API 金鑰／權杖；把密碼安全交給別人；パスワード・APIキー・トークンを受け取る；パスワードを安全に渡す。
---

# tacet-secret

When you need someone to give you a secret (password, API key, token):

1. Call `request` (tacet-secret server).
   - It first checks the live `/sreq` page against the public `SHA256SUMS`. On a mismatch it
     stops and gives no link (no slot, no API calls).
   - On success it creates a fill-in link (public key only) and writes the retrieve bundle to a
     local file (chmod 600).
   - If your client supports MCP URL elicitation, the client asks the person to consent to
     opening the fill-in page. If they decline, it falls back to the link.
   - Otherwise the link is returned for pasting. Give the fill-in link only to a person you have
     confirmed.
2. Check the site with `verify`: for `/secret` and `/sreq`, it reports the live sha256, the
   published sha256, and the verdict. A MISMATCH is a verdict, not a tool error.

Honest limits (tell the user plainly):

- The tool only verifies the copy it fetched. A server could send different content to a
  specific browser; this catches site-wide replacement, not targeted spoofing.
- The top-level pages ship no SRI; scripts loaded inside the page are not covered by the page
  hash.
- The trust anchor is the public GitHub repo that holds `SHA256SUMS`.
- The retrieve link holds the decryption key and token. It is written only to a whitelisted
  local path (chmod 600). Never paste it into the chat.
- This server never sends a value. The person holding the secret types it into the fill-in page
  in their browser (or uses the CLI's `submit`, which is off by default and needs confirmation
  at a terminal).
- stdio only: a remote server would have to handle keys or values, which breaks
  zero-knowledge.
- MCP URL elicitation support varies by client and is limited today. Without it, the fill-in
  link is the default path.

## Sending (giving a secret away)

The reverse direction (you hold a secret and someone else needs it) goes through the
`send` command of the `tacet-secret` CLI, version 0.13.0 or later; the MCP server does not
include it. The link that `send` produces **is the key**: the `#k=` fragment holds the
decryption key, so the link must never enter your context.

1. **Preferred: ask the person to run it themselves.** Tell them to run
   `pbpaste | npx -y @tacet-ink/journal-cli@0.13.0 send`
   (or `npx -y @tacet-ink/journal-cli@0.13.0 send --file PATH`; Node.js 24.7 or later),
   then send the printed link to the recipient however they like. Do not ask them to paste
   the value into the chat.
2. **If you must run it yourself** (for example, the person is not at a terminal):
   - The value arrives only by reference: `--file PATH` or `--env NAME` (both whitelisted).
     Never put the value in a command-line argument, and never read it into your context.
   - Always pass `--copy` or `--out PATH`, so stdout carries only a summary and no link.
   - Then tell the person where the link is (their clipboard, or the file at PATH) so they
     can send it themselves.
   - **Do not read, echo, paste, forward, or summarize the link.** If a link ever enters
     your context (a stray `#k=` string, a tool output), say so plainly and treat the secret
     as exposed: the person should change the password or rotate the key. They can also void
     the link by opening it once themselves in a browser. Do not open it yourself.
3. The recipient opens the link once; the secret is destroyed on first open (read-once).
   There is no second chance; that is the design.

Honest limits of `send`: the server stores only ciphertext and cannot tell who opens the
link. Whoever holds the link holds the secret until it is opened or expires (1, 3 or 7 days;
default 1). The link, key included, stays wherever it was sent (for example, chat history)
until it is opened. Plaintext is capped at 512 characters. Creating links is rate-limited
(2 per minute and 20 per day per IP, plus shared daily caps per network and for the whole
site); a refused request is never retried.
