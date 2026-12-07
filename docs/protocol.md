# Protocol surface

Tether is one MCP server behind OAuth 2.1, served by a duoduo channel. Everything an assistant can
do goes through the routes below. Each tool call becomes one JSON-RPC call to the duoduo daemon over
its local unix socket; the daemon does not know tether exists.

## Routes

| Path                                           | Methods   | Purpose                                                              |
| ---------------------------------------------- | --------- | -------------------------------------------------------------------- |
| `/mcp`                                         | POST      | The MCP endpoint (Streamable HTTP); GET answers 405, no SSE stream   |
| `/.well-known/oauth-protected-resource`        | GET       | Protected resource metadata (RFC 9728, origin resource)              |
| `/.well-known/oauth-protected-resource/mcp`    | GET       | Protected resource metadata (RFC 9728 §3.1, `/mcp` resource)         |
| `/.well-known/oauth-authorization-server`      | GET       | Authorization server metadata (RFC 8414)                             |
| `/register`                                    | POST      | Loopback-only dynamic client registration (RFC 7591, public clients) |
| `/authorize`                                   | GET, POST | The authorize page; the owner approves with a passkey                |
| `/token`                                       | POST      | Authorization code exchange                                          |
| `/revoke`                                      | POST      | Token revocation (RFC 7009)                                          |
| `/enroll`, `/enroll/options`, `/enroll/finish` | GET, POST | One-time passkey enrollment for the owner                            |

`/mcp` answers 401 to a token it does not find (missing, revoked, replaced, or issued under another
public URL), and 503 when it cannot read its grants: then the token was not checked, and the client
tries again.

Until `ALADUO_TETHER_PUBLIC_URL` is set, no OAuth or MCP route is served. Nothing else is served:
there are no cookies, and no route reads one.

## OAuth

- Clients identify with a Client ID Metadata Document: the `client_id` is an `https` URL whose JSON
  document names the client and its return addresses.
- Public native clients without a Client ID Metadata Document (such as Gemini CLI) can also register
  ephemerally at `POST /register` (RFC 7591). Dynamic registration accepts only
  `token_endpoint_auth_method: "none"`, `authorization_code` with `code`, and loopback `http` return
  addresses (`127.0.0.1`, `localhost` or `[::1]`). Registrations live in memory only with the
  challenge lifetime and cap (`ALADUO_TETHER_CHALLENGE_LIFETIME_MS`, `ALADUO_TETHER_CHALLENGE_CAP`),
  write nothing to disk before approval, and still require the owner's passkey.
- Grant type `authorization_code` only, with PKCE `S256`. The RFC 8707 `resource` parameter may be
  either `<public URL>` (with or without trailing `/`) or `<public URL>/mcp` (with or without
  trailing `/`); the token exchange must send the same resource as the authorization request, and
  the resulting grant is bound to `<public URL>`.
- Token endpoint authentication is `none` or `private_key_jwt` (RS256, keys from the document's
  `jwks_uri`), as the client's document declares. A client bound to `private_key_jwt` never gets a
  token on PKCE alone.
- Every authorization needs the owner's passkey on the authorize page. The page shows the client
  document URL and the return address, marked not yet verified. Only after the passkey does the
  channel fetch the client document and check the return address against it. The check is exact,
  except for an `http` return address on `127.0.0.1`, `[::1]` or `localhost`: there any port is
  accepted, as RFC 8252 section 7.3 requires for native apps, and scheme, host, path and query
  still match exactly (`localhost` does not match `127.0.0.1`). The token request must send the
  return address of its authorization request exactly, port included.
- The owner names each connection (lowercase letters, digits and `-`). The name is how duoduo knows
  the assistant: its session is `tether:<name>`, and its records carry that name as their source.
- Tokens do not expire. A connection ends when the owner revokes it
  (`duoduo channel tether revoke <name>`), when the assistant revokes its token, or when the public
  URL changes: every grant is bound to the public URL it was issued under.

An assistant whose client has no document of its own can be given one that the duoduo host keeps
locally (nothing is served for it; `/authorize` reads it from the host's state):
`duoduo channel tether client add <name> --redirect <uri>`. Its return addresses are loopback
`http` addresses and are checked by the same rule: any port, everything else exact.

### The built-in client

Every tether host carries one client document of its own, for the `duoduo-tether` command line
(see [cli.md](cli.md)). It is a constant of the channel: not a file, not served over HTTP, and
`/authorize` resolves it locally like a hosted document, so it needs no host configuration.

| Field                        | Value                                  |
| ---------------------------- | -------------------------------------- |
| `client_id`                  | `<public url>/clients/duoduo-tether`   |
| `client_name`                | `duoduo-tether`                        |
| `redirect_uris`              | `http://127.0.0.1/callback` (any port) |
| `token_endpoint_auth_method` | `none` (PKCE only)                     |

The authorize page marks it as built into this duoduo. Every agent that runs `duoduo-tether` shares
this one client, so the page's name field starts empty rather than with the client's name: an
authorization request for this client may carry a `name` parameter, which only fills the field in
advance, and the owner's entry is what counts. The name `duoduo-tether` is reserved:
`duoduo channel tether client add` refuses it, and a document stored under it by an earlier version
is never used; the channel names it in its log at start.

### Scopes

| Scope              | Allows                                |
| ------------------ | ------------------------------------- |
| `context:read`     | `GetContext`                          |
| `memory:read`      | `ReadMemory`                          |
| `events:read`      | `ReadEvents`                          |
| `sessions:read`    | Mail, together with `sessions:notify` |
| `sessions:notify`  | Mail, together with `sessions:read`   |
| `experience:write` | `RecordExperience`                    |

The three mail tools (`ListAddresses`, `SendMail`, `ReadMail`), MCP Events and push each need both
session scopes.

## Tools

| Tool               | What it does                                                                                         |
| ------------------ | ---------------------------------------------------------------------------------------------------- |
| `GetContext`       | Who the assistant is, duoduo's board in full, and a conversation id to pass on later calls in a chat |
| `ReadMemory`       | One file of duoduo's memory, as the board names it. Read-only                                        |
| `ReadEvents`       | duoduo's event log, one day per call, in the redacted external view. Read-only                       |
| `ListAddresses`    | Who the assistant can mail: the owner's channel sessions and the other connected assistants          |
| `SendMail`         | Mail to an address, or an answer to a mail with `in_reply_to`. Takes an `idempotency_key`            |
| `ReadMail`         | The mail sent to this assistant; with no argument, the unread mail, which then counts as read        |
| `RecordExperience` | Record the message answered, what was done and the outcome, so duoduo learns from it. Idempotent     |

A refused call is a tool result with `isError: true`, a sentence saying what happened and what to do
next, and a machine-readable reason in `_meta["duoduo/reason"]`. A successful call also carries
`structuredContent`, whose `text` field holds the same full text as the content block: some clients
give the model only `structuredContent`. Argument errors are JSON-RPC errors (`-32602`) with readable
text.

The server speaks the legacy MCP initialize handshake and the 2026-07-28 protocol. On 2026-07-28,
`tools/list` carries a cache hint only when the operator sets one (`ALADUO_TETHER_TOOLS_LIST_TTL_MS`).

### What the event log shows

`ReadEvents` returns the external view: human messages, duoduo's replies, mail and assistant records
in full; a tool call only as its name and whether it succeeded; job and internal events left out.

## Mail

- Each connected assistant is a duoduo session `tether:<name>` that runs no model. Sessions mail it
  with duoduo's `Notify` tool; the assistant reads with `ReadMail` and sends with `SendMail`.
- Mail to a channel session starts a turn there. Mail to an assistant starts nothing: it waits until
  that assistant reads it.
- Addresses are channel sessions and connected assistants. Jobs, subconscious and system sessions
  are not addresses; mail from a job to an assistant is returned to the job with the reason.
- Mail to an assistant that is not connected, or whose connection ends before it reads the mail,
  comes back to the sender once.
- A mail carries no task state, no expiry and no retry. The sender session a mail names says where
  it was sent from. It is not an authorization.

### Being told about mail

Three ways, all carrying no mail content; the assistant then calls `ReadMail`:

- **Push** (2026-07-28 clients): `subscriptions/listen` on the resource `duoduo://mailbox/<grant>`
  holds an event stream open and sends `notifications/resources/updated` per mail. `resources/read`
  of that resource (`application/json`, `{"unread": [{"id", "from"}], "note"}`) lists the unread
  mail as id and sender only, exactly the mail `ReadMail` with no argument would return, and
  acknowledges nothing. When a connection is revoked (by the owner or at `/revoke`) or replaced by
  a new approval, its open listen streams end.
- **MCP Events**: an event subscription with a callback URL; one signed delivery per mail.
- **Doorbells**: the operator registers an HTTPS endpoint per assistant
  (`duoduo channel tether doorbell add <name> --url <url> --auth hmac|bearer`); one POST per mail,
  signed per Standard Webhooks with `hmac`, no retry. A ring the endpoint does not answer is
  abandoned after `ALADUO_TETHER_CIMD_TIMEOUT_MS` (see [deployment.md](deployment.md)), the same bound
  as an event delivery.

A missed notice costs only latency: the mail is there at the next `ReadMail`.
