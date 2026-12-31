# astrlink-relay

[中文](README.zh-CN.md)

astrlink-relay is a lightweight, open-source relay for AstrLink Connect. It
forwards encrypted traffic between devices and offers an optional mailbox for
offline devices. Written in pure Go, it runs as a single binary or in a
[scratch container](deploy/Dockerfile) and is licensed under
[Apache-2.0](LICENSE).

## Security and privacy

AstrLink clients provide the primary protection through end-to-end encryption
and hybrid post-quantum cryptography (PQC).

- `/v1/tunnel` bridges two WebSocket connections through a pairing room or a
  registered route. It forwards binary messages in memory. On Unix, the relay
  disables core dumps at startup (`RLIMIT_CORE=0`).
- `/v1/box/{mailbox_id}` holds one encrypted snapshot per mailbox, up to 2 MiB.
  By default it expires 30 days after the last write. The relay stores separate
  SHA-256 hashes for read and write tokens. Clients use ETags to avoid
  overwriting a newer snapshot. In disk mode the relay encrypts each record with
  AES-256-GCM and derives filenames with HMAC-SHA-256 using a separate secret
  pepper.

The relay sees client IP addresses, connection times, byte counts, routing
information and opaque mailbox IDs. It logs no payloads, tokens or IP addresses.
Check logging separately on any proxy that terminates TLS.

## Run locally

Use Go 1.26 or later. Make sure the Go install directory for binaries is on your
`PATH`.

```sh
go install github.com/Calcium-Ion/astrlink-relay/cmd/astrlink-relay@latest
astrlink-relay
```

From a source checkout, you can also run `go run ./cmd/astrlink-relay`. Check
`http://127.0.0.1:8080/healthz` for `ok`. Metrics are available at
`http://127.0.0.1:9090/metrics`. Mailboxes are in memory by default and
disappear on restart. Run `astrlink-relay --help` to see all flags and defaults.

## Deploy on Linux

Both templates serve TLS 1.3 on port 8443 and persist mailboxes on disk. Follow
the [self-hosting guide](deploy/self-hosting.md) to install `fullchain.pem` and
`key.pem` in `/etc/astrlink-relay/tls/`. Generate the storage key once from 32
random bytes, encode it as hex or base64 and save it as
`/etc/astrlink-relay/storage.key` with mode `0400`.

### Docker Compose

Give UID 65532 read access to the TLS files. On a new host, create the storage
key for that user with OpenSSL. Keep the same key across restarts.

```sh
sudo sh -ec '
  umask 377
  set -C
  openssl rand -hex 32 > /etc/astrlink-relay/storage.key
  chmod 0400 /etc/astrlink-relay/storage.key
  chown 65532:65532 /etc/astrlink-relay/storage.key
'
```

Start the [Compose service](deploy/docker-compose.yml) from the repository root
and check the public hostname.

```sh
docker compose -f deploy/docker-compose.yml up -d --build
curl https://your-relay.example.com:8443/healthz
```

### systemd

Create the `astrlink-relay` user and group. Give that user ownership of the
storage key and read access to the TLS files. Install the binary at
`/usr/local/bin/astrlink-relay` and start the
[service](deploy/astrlink-relay.service) from the repository root.

```sh
sudo install -m 0644 deploy/astrlink-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now astrlink-relay
```

## Connect AstrLink

In AstrLink desktop, open **My Devices > Sync & Network > Self-hosted relay**.
Enter `wss://your-relay.example.com:8443` for the templates above or
`wss://your-relay.example.com` if your public endpoint uses port 443.

See the [self-hosting guide](deploy/self-hosting.md) for limits, Nginx and
Cloudflare Tunnel, and the [v1 protocol](protocol/v1/spec.md) and
[test vectors](protocol/v1/vectors_test.go) for client behavior.
