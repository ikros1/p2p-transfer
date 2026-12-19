# 配置目录

这个目录在初始部署包中只包含本说明。初始化命令会生成服务端配置和客户端包。

## 生成的文件

| 路径 | 生成命令 | 说明 |
| --- | --- | --- |
| `project.json` | `./p2p-transfer set-root` | 项目绝对路径、`public_host`、TCP/UDP 监听地址、宝塔证书源目录和同步间隔。 |
| `server.json` | `./p2p-transfer init` | 服务器配置：TLS 证书绝对路径、证书同步、两个角色密码、监听、日志文件和 UDP 地址。 |
| `../clients/windows/p2p-transfer/` | `./p2p-transfer init` | Windows 客户端包，包含本端 `client.json`。 |
| `../clients/ubuntu/p2p-transfer/` | `./p2p-transfer init` | Ubuntu 客户端包，包含本端 `client.json`。 |
| `../logs/server.log` | 服务端运行时 | 事件日志；正常文件传输不写入。 |

`project.json` 中与证书有关的字段：

```json
{
  "cert_source_dir": "/www/server/panel/vhost/cert/p2p.ikaros.love",
  "cert_sync_seconds": 60
}
```

`server.json` 新增字段：

```json
{
  "public_host": "p2p.ikaros.love",
  "cert_sync": {
    "source_dir": "/www/server/panel/vhost/cert/p2p.ikaros.love",
    "interval_seconds": 60
  },
  "log_file": "/www/wwwroot/p2p.ikaros.love/p2p-transfer/logs/server.log"
}
```

## 安全说明

- `server.json` 保存两个角色的明文密码（挑战应答验证需要），文件权限为 `0600`。
- 服务端根目录同时包含 `certs/privkey.pem`、`logs/` 和 `clients/`；不要把整个 `p2p-transfer` 目录发给客户端或放到公开 URL。
- 客户端包只包含本端密码和公开 CA，不包含服务端配置和 TLS 私钥。
- 如果目录位于网站根目录下，必须按 `deploy/nginx/baota-cert-renewal-only.conf` 让 Nginx 只保留证书续签，或至少禁止直接访问 `/p2p-transfer/`。
- 初始化或更改密码后，需要重新分发对应客户端包；`init -force` 会轮换两个角色密码。
- 证书续期由宝塔自动续签并同步，不需要重新执行 `init`。
