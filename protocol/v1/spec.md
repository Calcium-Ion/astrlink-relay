# AstrLink Connect relay v1

Use HTTPS and WSS with TLS 1.3 on public networks. Clients authenticate their
peers, encrypt application data and check freshness end to end. The relay sees
connection metadata, routing information, object sizes and traffic timing.
Possession of a room number alone does not authenticate a peer.

## Tunnel

Upgrade `GET /v1/tunnel` with `Sec-WebSocket-Protocol: astrlink-relay.v1`.
Before the WebSocket upgrade, the relay returns HTTP 400 if the client
percent-encodes the path, adds a query string (even a trailing `?`) or omits the
required subprotocol. It returns HTTP 429 if the request exceeds a concurrent
connection limit or the per-source upgrade rate limit. At the socket limit, the
listener may close the connection before sending an HTTP response.

Put routing credentials only in the first WebSocket text message. Send that
message within 5 seconds, as a UTF-8 JSON object of at most 4096 bytes. Field
names are case sensitive. Duplicate keys, extra fields, trailing values and
incorrect types are invalid. Every request includes the number `"v":1` and one
string `op`.

| Operation  | Additional fields                               | Result       |
| ---------- | ----------------------------------------------- | ------------ |
| `reserve`  | `room`, optional `ttl_sec`                      | `waiting`    |
| `join`     | `room`                                          | `bridged`    |
| `register` | `route_id`, `register_token`, `dial_token_hash` | `registered` |
| `dial`     | `route_id`, `dial_token`                        | Waits        |
| `accept`   | `route_id`, `register_token`, `session_id`      | `bridged`    |

A room is 6–12 decimal digits or 6–12 uppercase RFC 4648 Base32 characters. For
`reserve`, set `ttl_sec` to an integer from 1 to 300 (default 300). The relay
replies with the selected lifetime, for example
`{"v":1,"ok":true,"state":"waiting","expires_in":300}`. Each reservation admits
one `join`, which bridges both sockets. Closing a waiting socket cancels the
reservation. The name is released on disconnect, bridge completion or expiry.
Expiry leaves an already established bridge running.

A successful `register` returns `{"v":1,"ok":true,"state":"registered"}`. When a
client sends `dial`, the registered socket receives
`{"v":1,"op":"incoming","session_id":"…"}`. The dialing socket waits for a new
socket to claim the pending dial with `accept`. A dial can be claimed only once.
Both sockets then enter the bridged state.

Encode route IDs, tunnel tokens, hashes and relay-generated session IDs as 43
characters of canonical unpadded base64url. Generate independent 32-byte random
IDs and tokens. Registration rejects identical registration and dial
credentials. Compute `dial_token_hash` as base64url of SHA-256 over the
**decoded 32 bytes** of the dial token. For example, the test token
`AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM` produces
`ZIqlxXn7MPOK90TZfW7IQMepEnekmaDXgPPnMU7KCQs`.

The registration socket stays open for multiple incoming dials. Re-registering
requires the same registration token while the route is held. Replacement or
disconnect cancels unclaimed dials and preserves existing bridges. Pending dials
time out after 30 seconds by default.

A missing room, unavailable route, wrong credential or invalid claim yields
`{"v":1,"ok":false,"code":"UNAVAILABLE"}`. The same error shape uses
`ROOM_TAKEN` for reservation collisions, `INVALID` for malformed controls and
`RATE_LIMITED` for excess reservations. A deadline or size violation may close
the socket directly.

Each endpoint waits for `{"v":1,"ok":true,"state":"bridged"}` before sending
binary messages. The relay preserves message boundaries and bytes. A text
message, a binary message larger than 64 KiB (including fragments), or exceeding
the combined 16 MiB session budget ends the bridge. Default limits include a 256
KiB buffer per direction and a 10-second write deadline. Answer the relay's
30-second pings. Three unanswered pings or five minutes without payload traffic
end the connection. Client Pings are limited to 60 per connection per minute by
default. Each empty binary message costs 64 budget bytes. Nonempty messages cost
their exact payload length. After a normal Close, the relay drains accepted
messages to the destination in order within one write timeout before sending
Close. The relay discards an interrupted message. A normal Close between
fragments still drains all earlier complete messages.

## Mailbox

Use `/v1/box/{mailbox_id}` with no query string. The ID is a random 32-byte
value encoded as 64 lowercase hex digits or canonical unpadded base64url. Keep
the same spelling for all requests. The encoded string identifies the mailbox.
Invalid paths and queries return 400. On every method, repeating `If-Match`,
`If-None-Match`, `X-AstrLink-Read-Token-Hash` or `X-AstrLink-Box-Token` returns
400, even if the values are identical. Use only the conditions listed for each
method below. Conflicting conditions, weak tags, lists and unquoted tags
return 400. A syntactically valid stale tag is evaluated only after
authorization.

Send one `X-AstrLink-Box-Token` header. Generate separate high-entropy read and
write tokens, preferably 32 random bytes encoded as unpadded base64url. Box
tokens are opaque strings of 1–256 visible ASCII characters. The hash for
creation is unpadded base64url of SHA-256 over the **exact token header value**
in ASCII. In the test vectors, `reader-token` hashes to
`ulAFpAz1IS5KwBkBBMwSftqwEylLtxJ5qXWyeoCYLUU`.

| Method         | Token  | Condition                | Success    |
| -------------- | ------ | ------------------------ | ---------- |
| HEAD / GET     | Either | Optional `If-None-Match` | 200 or 304 |
| PUT to create  | Write  | `If-None-Match: *`       | 200        |
| PUT to replace | Write  | `If-Match`               | 200        |
| DELETE         | Write  | Optional `If-Match`      | 204        |

HEAD and GET accept one ETag or `*` in `If-None-Match`. A match returns 304. A
200 response includes `ETag`, `Content-Length` and the UTC RFC 3339 timestamp
`X-AstrLink-Box-Expires`. GET returns the original bytes as
`application/octet-stream`.

Creation also requires `X-AstrLink-Read-Token-Hash`. For replacement or
conditional deletion, send the exact previous quoted ETag in `If-Match`.

Upload one opaque encrypted object of at most 2 MiB. Each successful PUT
replaces any prior object, refreshes the expiry (default 30 days, maximum 90
days) and returns a fresh quoted `ETag`, even for identical data.

An expired or absent mailbox and a failed authorization return the same empty
404 for operations on existing objects. Creation initializes a free ID. A
missing PUT condition returns 428, conflicting conditions or malformed headers
return 400, a stale version returns 412, an oversized body returns 413, rate
limits return 429 and exhausted storage returns 507. On 412, fetch the latest
object and resolve conflicts on the client before retrying.

By default GET and HEAD share 120 requests per source per minute, DELETE allows
20, and PUT allows 60 with an additional 20 per authorized mailbox. Each PUT
attempt counts against the source limit, including failed uploads and version
conflicts. Only a mailbox rate rejection refunds the source. The mailbox limit
counts committed creations and updates admitted after authentication and version
checks. GET and PUT payload bytes share the 128 MiB per-minute source budget
with tunnel sends. IPv4-mapped addresses use the IPv4 bucket and IPv6 uses a
/64. Operators may set lower limits. See [wire tests](vectors_test.go) for
complete request sequences and byte-level examples.
