# 证书目录

这个目录保存服务端 TLS 证书的本地副本。推荐由宝塔自动续签，程序自动同步；不改宝塔自动续签流程。

## 推荐：宝塔证书自动同步

`set-root` 会尝试自动发现：

```text
/www/server/panel/vhost/cert/<public_host>/
```

例如本项目：`/www/server/panel/vhost/cert/p2p.ikaros.love/`。

也可显式指定：

```bash
./p2p-transfer set-root -cert-source /www/server/panel/vhost/cert/p2p.ikaros.love -cert-sync-seconds 60
```

程序查找以下文件：

| 源文件（优先） | 兼容文件名 | 目标 |
| --- | --- | --- |
| `fullchain.pem` | `cert.pem`、`public.pem` | `certs/fullchain.pem` |
| `privkey.pem` | `key.pem` | `certs/privkey.pem` |

- `init` 会先同步一次，再校验并生成配置。
- 服务端启动时会同步；运行期间按 `cert-sync-seconds` 周期检查。
- 宝塔续签后，服务端自动复制新证书并热加载，不需要重启、不需要重新执行 `init`、不需要重新下载客户端。
- 服务端只接受证书/私钥匹配、在有效期内、覆盖 `public_host` 的文件；不合格的新文件不会替换当前可用证书。
- 服务端运行用户必须能读取宝塔证书目录，并能写入 `certs/` 和 `logs/`。

宝塔站点只用于证书续签，不要配置反向代理；参考 `deploy/nginx/baota-cert-renewal-only.conf`。站点其他路径应关闭，避免暴露项目目录。

## 客户端信任

宝塔通常使用公共 CA（Let's Encrypt 等）。此时客户端配置的 `ca_cert` 为空，客户端使用系统根证书；证书续期不需要更新客户端。新版本客户端会收到服务端的“证书更新通知推送”并记录日志，但该通知不改变客户端信任根。

如果使用私有 CA，把根证书放到 `certs/ca.pem` 或宝塔证书目录的 `ca.pem`。只要根 CA 不变，叶子续期不需要更新客户端；根 CA 变化时才需要重新分发客户端包。

自签叶子证书仅作为手工回退：叶子续期后客户端需要重新分发；建议改用宝塔公共 CA 或稳定的私有 CA。

## 手工回退模式

没有宝塔或没有自动同步目录时，`set-root` 的证书源为空，`init` 继续使用手工证书：

```bash
cp /实际证书目录/fullchain.pem ./certs/fullchain.pem
cp /实际证书目录/privkey.pem ./certs/privkey.pem
chmod 600 ./certs/privkey.pem
./p2p-transfer init
```

可选 `certs/ca.pem` 用于客户端信任私有 CA。手工模式下修改 `certs/` 文件也会触发热加载，但不会自动从宝塔目录复制。

## 权限与续期

- `privkey.pem`、`fullchain.pem` 写入权限为 `0600`。
- 证书私钥不会进入客户端包；客户端包只有在私有 CA/自签时需要公开的 `ca.pem`。
- 宝塔证书续期任务需要保持开启。程序只同步结果，不调用宝塔续签任务。
- 如果服务以 systemd 的非 root 用户运行，需要为该用户授予以读取宝塔证书目录、写入 `certs/` 和 `logs/` 的权限。
