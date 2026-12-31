# astrlink-relay

[English](README.md)

astrlink-relay 是 AstrLink
Connect 的轻量级开源中继服务，可在设备间转发加密数据，也可通过信箱为离线设备暂存加密快照。

中继用纯 Go 编写，可部署为单个可执行文件或
[scratch 容器](deploy/Dockerfile)，采用 [Apache-2.0](LICENSE) 许可证。

## 安全与隐私

数据安全主要依靠 AstrLink 客户端的端到端加密和混合后量子密码技术（PQC）。

- `/v1/tunnel`
  通过临时配对房间或已注册的路由连接两个 WebSocket 端点，在内存中转发二进制消息。在 Unix 上，中继启动时会禁用核心转储（`RLIMIT_CORE=0`）。
- `/v1/box/{mailbox_id}` 为每个信箱保存一份加密快照，最大 2
  MiB，默认在最后一次写入 30 天后过期。中继分别保存读令牌和写令牌的 SHA-256 哈希值。
- 客户端通过 ETag 避免覆盖较新的快照。
- 磁盘模式下，中继使用 AES-256-GCM 加密每条记录，并用独立密钥（pepper）对信箱 ID 做 HMAC-SHA-256 运算来生成文件名。

中继可以看到客户端 IP 地址、连接时间、传输字节数、路由信息和不透明的信箱 ID。中继不会将数据内容、令牌或 IP 地址写入日志。如果由代理终止 TLS，请单独检查代理的日志设置。

## 本地运行

使用 Go
1.26 或更高版本安装最新版。确认 Go 的可执行文件安装目录已加入 PATH，然后启动中继。

```sh
go install github.com/Calcium-Ion/astrlink-relay/cmd/astrlink-relay@latest
astrlink-relay
```

也可以在源码根目录运行 `go run ./cmd/astrlink-relay`。访问
`http://127.0.0.1:8080/healthz` 应返回 `ok`。监控指标见
`http://127.0.0.1:9090/metrics`。信箱默认使用内存存储，重启后会清空。运行
`astrlink-relay --help` 查看全部参数和默认值。

## 在 Linux 上部署

两种部署模板都在 8443 端口提供 TLS
1.3 服务，并将信箱保存到磁盘。按[自托管指南](deploy/self-hosting.md)将
`fullchain.pem` 和 `key.pem` 安装到 `/etc/astrlink-relay/tls/`。

首次部署时生成 32 个随机字节作为存储密钥，用十六进制或 base64 编码，保存到
`/etc/astrlink-relay/storage.key`，文件权限设为 `0400`。

### Docker Compose

确保 UID
65532 能读取 TLS 文件。首次部署时，可用 OpenSSL 为该用户创建存储密钥。重启时请沿用原密钥。

```sh
sudo sh -ec '
  umask 377
  set -C
  openssl rand -hex 32 > /etc/astrlink-relay/storage.key
  chmod 0400 /etc/astrlink-relay/storage.key
  chown 65532:65532 /etc/astrlink-relay/storage.key
'
```

在仓库根目录启动
[Compose 服务](deploy/docker-compose.yml)，并用公网域名检查服务是否正常。

```sh
docker compose -f deploy/docker-compose.yml up -d --build
curl https://your-relay.example.com:8443/healthz
```

### systemd

创建 `astrlink-relay`
用户和同名用户组。将存储密钥文件的所有者设为该用户，并确保该用户能读取 TLS 文件。

将可执行文件安装到
`/usr/local/bin/astrlink-relay`，然后在仓库根目录安装并启动[服务](deploy/astrlink-relay.service)。

```sh
sudo install -m 0644 deploy/astrlink-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now astrlink-relay
```

## 连接 AstrLink

在 AstrLink 桌面端打开 **My Devices > Sync & Network > Self-hosted
relay**（我的设备 > 同步与网络 > 自托管中继）。使用上述模板时，填写
`wss://your-relay.example.com:8443`。如果公网入口使用 443 端口，填写
`wss://your-relay.example.com`。

配额限制、Nginx 反向代理和 Cloudflare
Tunnel 配置见[自托管指南](deploy/self-hosting.md)。另见
[v1 协议](protocol/v1/spec.md)和[测试向量](protocol/v1/vectors_test.go)。
