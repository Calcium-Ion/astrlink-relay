# Self-hosting a single relay

On Linux, choose [systemd](astrlink-relay.service) or
[Docker Compose](docker-compose.yml). Both examples serve TLS 1.3 directly on
port 8443, keep metrics on `127.0.0.1:9090` and use disk storage.

1. Install the certificate chain and private key as `fullchain.pem` and
   `key.pem` in `/etc/astrlink-relay/tls`. Allow the relay to read both files.
   Compose mounts this directory read-only. Set `RELAY_TLS_DIR` to change the
   host directory.
2. Generate a storage key once from 32 random bytes encoded as hex or base64.
   Keep it stable across restarts and out of shell history, images and logs.
   Save it in `/etc/astrlink-relay/storage.key` with mode `0400`, owned by UID
   65532 for Compose or by the `astrlink-relay` user for systemd. Compose
   accepts an absolute host path in `RELAY_STORAGE_MASTER_KEY_FILE`. The
   read-only mount is included by default, so the secret overlay is optional.
3. For systemd, create the service user and group, install the binary at
   `/usr/local/bin/astrlink-relay` and the unit in `/etc/systemd/system/`, then
   run `systemctl daemon-reload` and `systemctl enable --now astrlink-relay`.
   For Compose, run the following from the repository root.

```sh
docker compose -f deploy/docker-compose.yml up -d --build
```

Check `https://<relay-hostname>:8443/healthz` using the certificate hostname.

## Volume ownership

The non-root container writes encrypted objects only to the named volume at
`/data` in disk mode. Give a single process exclusive use of the directory. The
relay holds an exclusive `.lock` file handle until all requests and cleanup
finish. Unix storage directories are restricted to `0700`. Use a dedicated
directory and a filesystem supporting file locking and atomic rename. The relay
syncs the directory on Unix. Windows uses exclusive file sharing and skips
directory sync. Back up the master key separately from any volume backups. A
missing key, authentication failure or restored dataset above configured limits
prevents disk mode from starting. Existing snapshots expire 30 days after their
last write by default. Cleanup runs every minute. Retained backups need their
own deletion schedule.

## Configuration

Run `astrlink-relay --help` to list flags and defaults. Each flag also accepts
an environment variable formed by uppercasing its name, replacing hyphens with
underscores and adding `RELAY_`. An explicit flag overrides its environment
variable even if the variable is malformed. For example,
`RELAY_BOX_TTL=bad astrlink-relay --box-ttl 7d` sets a seven-day TTL. Without
`--box-ttl`, the same invalid value prevents startup. The maximum TTL is 90
days.

Both examples set a 20-second ping interval, 4096 connections, 50000 boxes and 2
GiB of total payloads. Adjust these ceilings to fit available memory and disk.
The binary defaults to memory storage, 1024 connections, 10000 boxes and 1 GiB.
`RELAY_STORAGE_BYTES` limits aggregate object payloads. Allow additional space
for encrypted metadata, the temporary replacement file and filesystem overhead.
`RELAY_MAX_BOXES` also bounds small and empty objects. Size memory for stored
payloads, tunnel buffers and in-flight box requests. The default limit is 32
concurrent mailbox requests. `RELAY_IP_BOX_CONCURRENCY` defaults to 6 and must
be smaller than `RELAY_BOX_CONCURRENCY`. IPv6 clients share quotas within a /64.
Direct TCP connections are capped per source. Behind the proxy, Nginx enforces
`limit_conn` and a header deadline while the relay limits forwarded clients. The
[Nginx example](nginx-example.conf) assumes no CDN.

Compose passes optional quota, size, TTL and timeout environment settings
through to the binary. It supplies the listener addresses and volume path. The
Dockerfile pins the Go 1.26.10 Bookworm builder to a multi-platform OCI index
digest. Update the tag and digest together when upgrading. The build uses the Go
toolchain proxy default unless you export `GOPROXY` for Compose or pass
`--build-arg GOPROXY=...` to Docker.

## Reverse proxy with Nginx

To use the Nginx example, terminate TLS at Nginx. Replace the relay `--listen`,
`--tls-cert` and `--tls-key` arguments with
`--listen=127.0.0.1:8080 --trust-proxy --trusted-cidrs=127.0.0.1/32`. Remove the
Compose TLS mount. Configure the hostname and certificate paths in Nginx and
check with `nginx -t` before reloading. Keep plaintext access private and
overwrite `X-Forwarded-For` at the proxy. Use SIGTERM for shutdown. Clients
reconnect and register again after a restart.

## Cloudflare Tunnel

For a connector on the same host, keep the relay's TLS settings and change the
listener to `--listen=127.0.0.1:8443`. Route the public hostname to
`https://127.0.0.1:8443` and set the connector's origin server name to the
hostname on the relay certificate. Keep certificate verification enabled.
Require TLS 1.3 at the edge, allow WebSocket upgrades and bypass caching for
`/v1/box/*`.

With these settings all clients share the connector's IP limits. For per-client
limits, use a dedicated local proxy that accepts only the connector and
overwrites `X-Forwarded-For` with a verified client address. Trust only that
proxy in the relay. Check the proxy's handling of client addresses before
enabling forwarded headers.

## Privacy boundary

Clients must encrypt and authenticate their payloads end to end. The relay can
observe IP addresses, routing and mailbox identifiers, connection times,
ciphertext sizes and request frequency while handling traffic. It authenticates
bearer credentials and retains only their hashes in relay state. A TLS proxy can
also see request paths and headers. Keep access logs and body buffering
disabled, including on any upstream services. Review provider and CDN logging
separately and disclose actual retention periods to users. See the
[v1 protocol](../protocol/v1/spec.md) for the client contract.
