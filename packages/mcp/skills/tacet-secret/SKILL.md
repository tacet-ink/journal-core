---
name: tacet-secret
description: Use when someone needs to hand you a password, API key, or token. Do not let the value be pasted into the chat. Call the tacet-secret request tool to open a zero-knowledge fill-in slot (the fill-in link contains no secret, only a public key; send it only to the person who holds the value. The live /sreq page is checked against the public SHA256SUMS first.) 觸發詞：索取密碼／API 金鑰／權杖；パスワード・APIキー・トークンを受け取る。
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
