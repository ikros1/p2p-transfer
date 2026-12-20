# P2P 文件传输（Windows ↔ Ubuntu）

一个自建的跨公网 P2P 文件传输工具：公网服务器负责密码认证、信令、UDP 打洞协调和中继回退；Windows 端是原生 Win32 桌面程序，Ubuntu 端是无界面客户端。

- **不使用 WebRTC**，没有 SDP/ICE/DTLS/STUN 依赖。
- **不提供浏览器、WebView、HTML 或本地 HTTP 界面**。Windows 客户端不监听任何本地端口，也不会打开浏览器。
- 角色密码在服务端初始化时用 `crypto/rand` 生成，不用手工想密码；两端启动时自动认证，不弹密码输入框。
- 服务器目录就是部署包目录：写绝对路径、初始化一步完成，并在服务端生成 Windows / Ubuntu 两个客户端包。
- 宝塔负责证书自动续签；服务端从宝塔证书目录自动同步、校验证书并热加载，续期不需要重启服务或重新下载客户端。
- 证书更新后服务端向在线客户端推送更新通知；通知不改变客户端信任根，客户端继续按公共 CA（或长期根 CA）校验 TLS。
- 每个客户端包只带自己的角色密码，不包含服务端配置、TLS 私钥和另一端密码。
- 文件按 **10 MiB 逻辑分片**传输，逐片 SHA-256 校验；接收端先写临时文件，再原子落盘；支持取消/断线后的断点续传。
- 发送端可在每个分片确认后停顿，Windows 界面可调，默认 **100 ms**；用于在持续上传时给控制连接留出带宽空隙。
- 服务端事件日志只记录登录、证书更新/推送、错误等非传输事件，不记录正常文件传输的成功过程。
- 认证失败输出固定日志字段，附带 fail2ban 过滤器与 jail 示例。

## 目录

| 路径 | 内容 |
| --- | --- |
| `cmd/p2p-transfer` | Linux 管理/启动器：`set-root`、`init`、`server`、`client` |
| `cmd/server` | 公网服务器 |
| `cmd/windows-client` | Windows 原生 GUI 客户端 |
| `cmd/ubuntu-client` | Ubuntu 无界面客户端 |
| `internal/bootstrap` | 服务端初始化、证书校验、角色密码生成、客户端包生成 |
| `internal/certmgr` | 宝塔证书目录同步、证书校验、TLS 热加载 |
| `internal/logx` | 结构化服务端日志、stderr/journal 与文件轮转输出 |
| `internal/server` | 密码认证、双角色槽位、信令转发、UDP 注册、中继、证书更新推送 |
| `internal/udpnet` | 自建 UDP 打洞协议、KCP 适配器 |
| `internal/secure` | X25519 共享密钥之上的 AES-256-GCM 记录层 |
| `internal/agent` | 控制连接、文件任务、分片协议、续传状态、目录浏览 |
| `certs/README.md` | 证书文件放置说明 |
| `configs/README.md` | 配置目录说明 |
| `deploy/` | systemd、Docker、fail2ban、Nginx 示例 |
| `scripts/` | 构建脚本 |
| `dist/p2p-transfer/` | 构建后的统一部署包（运行构建脚本后生成） |

## 初始部署包和生成结果

构建脚本生成一个初始内容完全一致的 `p2p-transfer/` 目录，三个端点拿到的初始包相同：

```text
p2p-transfer/
  p2p-transfer              # Linux 管理/启动器
  p2p-transfer.exe          # Windows GUI 客户端
  bin/
    p2p-server              # 公网服务器
    p2p-ubuntu              # Ubuntu 客户端
  certs/README.md
  configs/README.md
  deploy/
  README.md
```

在公网服务器的 `p2p-transfer/` 内运行初始化后，目录新增：

```text
certs/fullchain.pem         # 从宝塔证书目录同步（或手工回退）
certs/privkey.pem           # 从宝塔证书目录同步（或手工回退）
certs/ca.pem                # 可选，私有 CA 时使用
configs/project.json        # set-root 生成，记录证书源目录
configs/server.json         # init 生成，含证书同步和日志配置
logs/server.log             # 服务端事件日志（运行后生成）
clients/
  README.md
  windows/p2p-transfer/      # 发给 Windows
    p2p-transfer.exe
    client.json
    certs/ca.pem             # 仅自签名或私有 CA 时
  ubuntu/p2p-transfer/       # 发给 Ubuntu
    p2p-transfer
    bin/p2p-ubuntu
    client.json
    certs/ca.pem             # 仅自签名或私有 CA 时
```

**不要把服务器根目录整体发给客户端**：里面包含 `configs/server.json`、`certs/privkey.pem` 和两个角色密码。`init` 默认生成两个独立的、可直接启动的客户端包，客户端只需要下载与自己角色对应的那个包。

## 服务端部署

下面的路径使用宝塔站点根目录下的项目位置：

```text
/www/wwwroot/p2p.ikaros.love/p2p-transfer
```

服务器默认使用 TCP 8443（TLS/WebSocket）和 UDP 3478（UDP 注册/打洞协调）。客户端只出站，不需要入站端口。防火墙或云安全组需要放行这两个端口。

### 0. 上传部署包

把 `dist/p2p-transfer/` 上传到：

```text
/www/wwwroot/p2p.ikaros.love/p2p-transfer
```

如果通过 zip 上传，解压后确保 Linux 可执行权限存在：

```bash
cd /www/wwwroot/p2p.ikaros.love/p2p-transfer
chmod +x p2p-transfer bin/p2p-server bin/p2p-ubuntu
```

### 1. 写入项目绝对位置

```bash
cd /www/wwwroot/p2p.ikaros.love/p2p-transfer
./p2p-transfer set-root
```

`set-root` 使用管理器可执行文件所在目录作为项目根目录，并从父目录名推导公网主机：

```text
/www/wwwroot/p2p.ikaros.love/p2p-transfer
                         ^ parent = p2p.ikaros.love
```

写入 `configs/project.json`：

```json
{
  "root": "/www/wwwroot/p2p.ikaros.love/p2p-transfer",
  "public_host": "p2p.ikaros.love",
  "listen": "0.0.0.0:8443",
  "udp_listen": "0.0.0.0:3478",
  "cert_source_dir": "/www/server/panel/vhost/cert/p2p.ikaros.love",
  "cert_sync_seconds": 60
}
```

`set-root` 会自动发现宝塔证书目录 `/www/server/panel/vhost/cert/<public_host>`。如果目录或文件不存在，`cert_source_dir` 为空，`init` 回退到手工 `certs/` 模式。

如果父目录名不是域名、证书目录不在标准位置，或要换端口：

```bash
./p2p-transfer set-root -domain p2p.ikaros.love -port 8443 -udp-port 3478 \
  -cert-source /www/server/panel/vhost/cert/p2p.ikaros.love -cert-sync-seconds 60
```

再次运行 `set-root` 会更新 `configs/project.json`；如果已经初始化，改完地址/端口后需要重新初始化服务端配置。

### 2. 宝塔证书自动续签与同步

推荐由宝塔继续管理证书：

1. 在宝塔为 `p2p.ikaros.love` 保留 Let's Encrypt 等证书的自动续签任务；
2. 删除这个域名的反向代理项目（`p2p.ikaros.love` 的应用不经过 Nginx）；
3. 把 Nginx 站点限制为只允许证书续签验证，参考 `deploy/nginx/baota-cert-renewal-only.conf`，并保留宝塔实际使用的 ACME challenge location；
4. 确认宝塔证书目录通常为 `/www/server/panel/vhost/cert/p2p.ikaros.love/`，里面存在 `fullchain.pem` 和 `privkey.pem`。

详细规则见 [`certs/README.md`](certs/README.md)。程序会：

- `init` 前从证书源目录同步到项目 `certs/`；
- 服务启动时再次同步；
- 运行中按 `cert_sync_seconds`（默认 60 秒）检查；
- 证书变化后热加载，不需要重启服务；
- 只接受证书/私钥匹配、在有效期内且覆盖 `public_host` 的文件；
- 证书续期由宝塔完成，程序不主动调用宝塔任务。

如果不想使用宝塔或自动发现，仍可手工把 `fullchain.pem`、`privkey.pem` 放到 `certs/`，并将 `cert_source_dir` 留空。

### 3. 生成密钥、服务端配置和客户端包

```bash
./p2p-transfer init
```

`init` 会执行：

1. 读取 `configs/project.json`；
2. 如有 `cert_source_dir`，先从宝塔证书目录同步到 `certs/`；
3. 校验 `fullchain.pem`、`privkey.pem` 的匹配、有效期、主机名和证书链；
4. 用 `crypto/rand` 生成两个不同的角色密码；
5. 写入 `configs/server.json`，其中包含绝对 TLS 路径、`cert_sync`、`public_host` 和 `log_file`；
6. 写入 `clients/windows/p2p-transfer/client.json` 和 `clients/ubuntu/p2p-transfer/client.json`。

密码只写入配置文件，不会打印到终端。如果服务端配置或客户端包已存在，`init` 会拒绝覆盖；确认要轮换密码时使用：

```bash
./p2p-transfer init -force
```

`-force` 会让已有客户端配置失效，需要重新分发两个客户端包。证书续期由宝塔完成并自动同步/热加载，不需要重新 `init`，也不需要重启服务器。

如果 `set-root` 时没有推导出公网主机，`init` 会尝试用证书的 DNS/IP SAN 推导；仍然不能确定时会失败并提示重新运行 `set-root -domain`。证书必须覆盖最终使用的公网主机名。

### 4. 启动服务器

前台启动：

```bash
./p2p-transfer server
```

或者使用 systemd。`deploy/systemd/p2p-server.service` 已按上面的项目路径写成通过管理器启动：

```bash
sudo cp deploy/systemd/p2p-server.service /etc/systemd/system/p2p-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now p2p-server
sudo journalctl -u p2p-server -f
```

systemd 示例使用 `User=p2p`。请让运行服务端的用户能读取 `configs/server.json`、宝塔证书目录和 `certs/privkey.pem`，并能写入 `certs/` 和 `logs/`；最简单的是用同一个用户执行 `set-root` / `init`，或者初始化后把相应所有权/权限交给该服务用户。真实路径或运行用户不同时，请对应修改 unit 文件。后续替换新版本二进制和 unit 的完整流程见下方“升级到新版本（重新部署）”。

看到 `client connected`（带 `event=LOGIN_OK`）表示客户端已通过认证接入。服务端事件日志写入 `logs/server.log`，同时镜像到 stderr/systemd journal；认证失败行仍包含 `AUTH_FAILURE` 与 `ip=` 字段，供 fail2ban 匹配。正常文件传输不写服务端日志；具体事件见下文的“服务端日志”。

### 5. 下载并启动两个客户端

使用宝塔文件管理器、SCP 等受控方式下载：

```text
clients/windows/p2p-transfer/
clients/ubuntu/p2p-transfer/
```

不要把服务器根目录或 `clients/README.md` 所在目录放到公开下载链接。

Windows：

```powershell
cd p2p-transfer
p2p-transfer.exe client
```

也可以直接双击 `p2p-transfer.exe`。程序自动读取同目录的 `client.json`，不打开浏览器、不提示密码；会附带一个控制台窗口用于查看日志，原生 Win32 主窗口独立显示。

Ubuntu：

```bash
cd p2p-transfer
chmod +x p2p-transfer bin/p2p-ubuntu
./p2p-transfer client
```

两个客户端包都使用同一条 `client` 命令。配置里的接收目录和状态目录是包内相对路径：`received/` 和 `state/`，整个客户端目录需要运行用户可写。需要共享的 Ubuntu 目录由运行该客户端的用户权限决定。

### Ubuntu 开机自启（systemd）

Ubuntu 客户端可以用 systemd 注册为服务，系统启动后自动运行，无需手动执行 `./p2p-transfer client`。在 Ubuntu 上执行：

```bash
cd /www/wwwroot/p2p.ikaros.love/ubuntu/p2p-transfer
chmod +x p2p-transfer bin/p2p-ubuntu

sudo tee /etc/systemd/system/p2p-ubuntu.service >/dev/null <<'EOF'
[Unit]
Description=P2P Transfer Ubuntu client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=/www/wwwroot/p2p.ikaros.love/ubuntu/p2p-transfer
ExecStart=/www/wwwroot/p2p.ikaros.love/ubuntu/p2p-transfer/p2p-transfer client
Restart=on-failure
RestartSec=10
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now p2p-ubuntu
sudo systemctl status p2p-ubuntu --no-pager
sudo journalctl -u p2p-ubuntu -n 30 --no-pager
```

服务名为 `p2p-ubuntu`。`enable --now` 会立即启动并设置为开机自启；之后可用 `sudo systemctl restart p2p-ubuntu` 重启，用 `journalctl -u p2p-ubuntu -f` 持续查看日志。如果服务器上 Ubuntu 客户端包的路径不是 `/www/wwwroot/p2p.ikaros.love/ubuntu/p2p-transfer`，需要同时修改 `WorkingDirectory` 和 `ExecStart`。升级现有服务时保留该 unit 的路径和用户，并按下方“升级到新版本（重新部署）”替换二进制。

### 6. Nginx 只保留证书续签

项目放在 `/www/wwwroot/p2p.ikaros.love/p2p-transfer`，里面的 `configs/`、`certs/`、`clients/`、`logs/` 含服务器配置、TLS 私钥、角色密码和日志。不要让宝塔站点把它们作为静态文件暴露。

- 删除 `p2p.ikaros.love` 的反向代理项目；应用不通过 Nginx 转发。
- Nginx 仅保留宝塔自动续签所需的 ACME challenge 路径（通常是 `/.well-known/acme-challenge/`），其他路径返回 404/拒绝。
- 可按 `deploy/nginx/baota-cert-renewal-only.conf` 配置；如果宝塔已经生成自己的 ACME challenge location，保留它，不要用新文件覆盖掉续签配置。
- 现有 `deploy/nginx/p2p-transfer-deny.conf` 仍可作为额外的 `/p2p-transfer/` 禁止访问规则。

Nginx 的 80/443 只用于证书续签，P2P 服务仍直接监听 8443/TCP 和 3478/UDP。客户端包请从宝塔文件管理器或 SCP 下载。

## 升级到新版本（重新部署）

先确认新版本已通过测试并完成构建：

```bash
go test ./...
bash scripts/build.sh
# Windows PowerShell:
# powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

构建产物在 `dist/p2p-transfer/`。把新产物上传并解压到服务器的临时目录（本文使用 `/tmp/p2p-transfer-new`），后续只从该目录复制需要更新的可执行文件和 unit。不要直接解压覆盖整个项目目录，也不要删除已有配置、证书、客户端包或客户端状态。

### 1. 升级前：停止任务、备份、准备文件

先关闭 Windows 客户端，停止 Ubuntu 客户端服务和服务端，避免替换正在运行的二进制文件，并让活动传输在可控时间中断：

```bash
# 在 Ubuntu 客户端主机执行，先停客户端：
sudo systemctl stop p2p-ubuntu

# 在服务端主机执行：
sudo systemctl stop p2p-server
```

备份服务端配置和密钥。归档包含角色密码和 TLS 私钥，权限应限制为 root 可读：

```bash
cd /www/wwwroot/p2p.ikaros.love/p2p-transfer
backup=/root/p2p-server-config-$(date +%F-%H%M%S).tar.gz
sudo tar -czf "$backup" configs certs clients
sudo chmod 600 "$backup"
```

Ubuntu 客户端至少备份 `client.json` 和 `state/`：

```bash
cd /www/wwwroot/p2p.ikaros.love/ubuntu/p2p-transfer
backup=/root/p2p-ubuntu-client-$(date +%F-%H%M%S).tar.gz
sudo tar -czf "$backup" client.json state
sudo chmod 600 "$backup"
```

`received/` 是已接收文件，按需要另外备份；升级过程本身不会删除它。

升级原则：

- 常规升级不要运行 `./p2p-transfer init`，更不要运行 `init -force`；后者会轮换角色密码并让现有 Windows/Ubuntu 客户端配置失效。
- 只有路径、监听端口、证书配置确实变化时才运行 `set-root` 并重新初始化。
- 保留 `configs/`、`certs/`、`clients/`、客户端 `client.json`、`state/`、`received/` 和 `state/prefs.json`。

### 2. 升级服务端（p2p-server.service）

服务端有管理器和实际服务端两个可执行文件。unit 的 `ExecStart` 是 `.../p2p-transfer server`，管理器会再启动 `bin/p2p-server`，所以两个都要替换：

```bash
cd /www/wwwroot/p2p.ikaros.love/p2p-transfer
sudo cp p2p-transfer p2p-transfer.previous
sudo cp bin/p2p-server bin/p2p-server.previous
sudo install -m 755 /tmp/p2p-transfer-new/p2p-transfer ./p2p-transfer
sudo install -m 755 /tmp/p2p-transfer-new/bin/p2p-server ./bin/p2p-server
```

检查现有 unit 是否有本地修改，不要直接用模板覆盖自定义路径或用户：

```bash
systemctl cat p2p-server
diff -u /etc/systemd/system/p2p-server.service deploy/systemd/p2p-server.service || true
```

只有确认部署包中的 unit 有更新（或路径、用户发生变化）时，才把修改合并后安装并重新加载 systemd：

```bash
sudo install -m 644 deploy/systemd/p2p-server.service /etc/systemd/system/p2p-server.service
sudo systemctl daemon-reload
```

确认真实运行用户、工作目录和入口：

```bash
systemctl show p2p-server -p User -p Group -p WorkingDirectory -p ExecStart
```

示例 unit 使用 `User=p2p`，并限制只有 `certs/` 和 `logs/` 可写。确认该用户能读取 `configs/server.json`、`certs/` 和宝塔证书源，能写入 `certs/`、`logs/`；如果新版本需要新的可写目录，必须同步更新 unit 的 `ReadOnlyPaths`/`ReadWritePaths`，再执行 `daemon-reload`。

启动并检查：

```bash
sudo systemctl start p2p-server
sudo systemctl status p2p-server --no-pager
sudo journalctl -u p2p-server -n 80 --no-pager
```

已启用的服务升级时使用 `start`/`restart`，不需要重复执行 `enable --now`。

### 3. 升级 Ubuntu 客户端（p2p-ubuntu.service）

先确认真实路径和运行用户：

```bash
systemctl cat p2p-ubuntu
systemctl show p2p-ubuntu -p User -p Group -p WorkingDirectory -p ExecStart
```

README 前面的开机自启示例使用 `/www/wwwroot/p2p.ikaros.love/ubuntu/p2p-transfer` 和 `User=root`；`deploy/systemd/p2p-ubuntu.service` 是 `/opt/p2p-transfer`、`User=p2pclient` 的模板。不要盲目用模板覆盖已有的 unit。下面命令按 README 的 `/www/wwwroot/p2p.ikaros.love/ubuntu/p2p-transfer` 路径编写；如果你的 unit 使用 `/opt/p2p-transfer` 或其他目录，把 `cd` 和文件路径改成实际目录。

停止服务并替换管理器和 Ubuntu 客户端二进制。unit 运行的是管理器 `p2p-transfer client`，管理器再启动 `bin/p2p-ubuntu`：

```bash
sudo systemctl stop p2p-ubuntu
cd /www/wwwroot/p2p.ikaros.love/ubuntu/p2p-transfer
sudo cp p2p-transfer p2p-transfer.previous
sudo cp bin/p2p-ubuntu bin/p2p-ubuntu.previous
sudo install -m 755 /tmp/p2p-transfer-new/p2p-transfer ./p2p-transfer
sudo install -m 755 /tmp/p2p-transfer-new/bin/p2p-ubuntu ./bin/p2p-ubuntu
```

保留 `client.json`、`state/`、`received/` 和 `state/prefs.json`。如果 unit 的路径、用户和内容没有变化，不需要重新安装 unit；如果修改了 unit，则执行：

```bash
sudo systemctl daemon-reload
```

启动并检查：

```bash
sudo systemctl start p2p-ubuntu
sudo systemctl status p2p-ubuntu --no-pager
sudo journalctl -u p2p-ubuntu -n 80 --no-pager
```

旧 `client.json` 缺少新版本字段时会使用客户端默认值；只有服务端角色密码被轮换时，才需要更换 `client.json` 并重新分发客户端包。

### 4. 升级 Windows 客户端

关闭正在传输的 Windows 客户端，备份 `p2p-transfer.exe`、`client.json` 和 `state/`，用新的 `dist/p2p-transfer/p2p-transfer.exe` 替换同目录的可执行文件，保留 `client.json`、`state/`、`received/` 后重新启动。Windows 客户端不使用 systemd。

如果通过服务端生成的 `clients/` 目录分发客户端包，只替换包内二进制并保留包内 `client.json`：

- `clients/windows/p2p-transfer/p2p-transfer.exe`
- `clients/ubuntu/p2p-transfer/p2p-transfer`
- `clients/ubuntu/p2p-transfer/bin/p2p-ubuntu`

不要为了更新二进制而运行 `init -force`，它会轮换角色密码并要求重新分发所有客户端配置。

### 5. 升级顺序、验证与回滚

建议顺序：停止两个客户端 → 停止服务端 → 备份 → 升级服务端 → 升级 Ubuntu 客户端 → 升级 Windows 客户端 → 启动并验证。服务端和两端客户端应升级到同一新版本，不要长期混用旧客户端，以完整支持新增的配置和协议字段。

验证服务端：

```bash
systemctl is-active p2p-server
sudo journalctl -u p2p-server -n 80 --no-pager
```

验证 Ubuntu 客户端（在客户端主机执行）：

```bash
systemctl is-active p2p-ubuntu
sudo journalctl -u p2p-ubuntu -n 80 --no-pager
```

然后确认 Windows 界面显示“服务器：已连接”“Ubuntu：在线”，并完成一次小文件传输。升级重启会中断活动传输，断点仍保留，但进程重启本身不会恢复进行中的任务操作；升级后需要重新选择同一文件发起续传。

回滚时先停止服务，恢复旧二进制和旧 unit，重新加载 systemd 后启动：

```bash
sudo systemctl stop p2p-server
cd /www/wwwroot/p2p.ikaros.love/p2p-transfer
sudo cp p2p-transfer.previous p2p-transfer
sudo cp bin/p2p-server.previous bin/p2p-server
sudo systemctl daemon-reload
sudo systemctl start p2p-server
sudo systemctl status p2p-server --no-pager
```

Ubuntu 客户端同理恢复 `p2p-transfer.previous`、`bin/p2p-ubuntu.previous` 后重启。升级前更新过 unit 的，还要恢复旧 unit 再 `daemon-reload`。配置、证书和角色密码没有变化时，回滚不需要重新初始化或重新分发 `client.json`。

### 6. systemd 注意事项

- 只有修改了 `/etc/systemd/system/*.service`（路径、用户、`ExecStart`、`ReadWritePaths` 等）才需要 `sudo systemctl daemon-reload`；只替换二进制后执行 `start`/`restart`。
- 替换可执行文件前先 `stop` 服务，避免运行中的程序占用文件导致覆盖失败或被 systemd 重启；`enable --now` 只用于首次安装和启用。
- 服务名和实际路径用 `systemctl cat`、`systemctl show` 确认；不同部署可能是 `/www/wwwroot/p2p.ikaros.love/...` 或 `/opt/p2p-transfer`。
- 修改 unit 后可用 `sudo systemd-analyze verify p2p-server.service` 或 `p2p-ubuntu.service` 检查语法。
- 服务端证书续期由宝塔同步并热加载，不需要因为证书续期重启服务或重新部署；只有二进制或 unit 变化才按本节升级。

## 证书续期、热加载与推送

1. 宝塔按自己的自动续签任务更新证书目录。
2. 服务端按 `cert_sync_seconds` 检查源目录；发现变化后读取证书和私钥、校验、复制，再切换内存中的 TLS 证书。
3. 新客户端连接使用新证书；已有控制/中继连接不中断，服务不重启。
4. 服务重启时先同步宝塔当前证书；停机期间续签的证书也会自动生效。
5. 证书热加载成功后，服务端通过已认证控制连接向在线客户端发送 `server_cert_update` 通知。
6. 客户端用现有信任根校验证书链和主机名；成功后记录日志，失败只记录拒绝日志。客户端不修改自己的 CA 信任文件，TLS 信任仍由公共 CA/长期根 CA 保证。

因此，使用宝塔公共 CA 时，续期不需要重新下载客户端。要让客户端记录“收到更新通知”，需要一次性更新到带通知处理的新客户端包；之后每次证书续期都不再需要更新。离线客户端不补发通知，重新连接时会直接使用当前服务端证书。

## 服务端日志

服务端同时写入 stderr/systemd journal 和 `configs/server.json` 中 `log_file` 指定的文件（`init` 默认写 `logs/server.log`）。日志文件权限为 `0600`，按 10 MiB 轮转保留 3 个备份。

记录的事件：

- 服务启动/停止、监听地址、证书加载和来源、证书有效期；
- 客户端登录成功（`client connected`，含 `event=LOGIN_OK`、角色、IP）；
- 认证失败（`AUTH_FAILURE`，含 `ip=`，继续供 fail2ban 匹配）；
- 角色槽位占用（`SLOT_BUSY`）、客户端离线、对端上线/离线状态；
- 证书同步/热加载、证书更新推送成功或失败；
- 中继配对、中继连接错误、超时；
- 协议/服务/证书/连接错误；
- 失败或取消任务在服务端可见时的摘要日志。

**不记录正常文件传输**：成功文件传输的文件开始/完成、分块发送/确认、进度、正常目录浏览、正常任务协商均不写服务端日志。即使把 `log_level` 设为 `debug`，服务端也不会新增正常分块/进度日志；需要传输细节请查看客户端自身日志。

日志中不写入密码、文件内容、分块哈希或完整文件路径。

## 认证和网络行为

### 认证与两个客户端名额

- 服务器配置中保存 `windows_password`、`ubuntu_password`；Windows 客户端配置只写 `password`（Windows 密码），Ubuntu 客户端同理。密码不会在界面上询问。
- WebSocket 建连后使用密码做相互挑战应答（HMAC-SHA256 + 双方随机数），密码本身不在网络中传输。生产环境必须启用 WSS。
- 服务器为 `windows`、`ubuntu` 各维护一个控制连接槽位，第三个连接认证成功后会因槽位占用被拒绝（关闭码 4403），不会被当作密码错误记录。同一个角色重新连接会等待原连接断开。
- 客户端遇到错误密码后**停止自动重试**，避免把自己的 IP 打进 fail2ban；网络断开则自动重连。

### 打洞与中继

1. 两端启动后各自绑定一个 UDP 套接字，用认证成功后下发的会话 cookie 向服务器 UDP 端口注册，周期性续期。
2. 任务建立后，两端经控制通道交换临时 X25519 公钥，并各自上报本地候选地址；服务器在对端都准备好后下发 `p2p_info`（会话 ID 与对端候选）。Windows 在每次 P2P 准备前会刷新 UDP 注册并等待带匹配 token 的应答，使重试拿到端口变化后的最新公网映射。
3. 两端用共享密钥派生的 HMAC 密钥认证打洞探测包，向每个候选探测；收到自己随机数的有效响应后确认路径。确认后在同一 UDP 套接字上启动 KCP 可靠流。
4. P2P 确认后仍按 `p2p_keepalive_seconds`（默认 5 秒）发送认证保活，并接受来自新公网端口的合法保活包，自动更新对端地址。NAT 外部端口变化时可以继续沿用 KCP 流；超过 `p2p_idle_timeout_seconds`（默认 20 秒）收不到任何合法入站包则判定链路失效并结束本次尝试。
5. Windows 侧每次 P2P 尝试有 `p2p_timeout_seconds`（默认 12 秒）的建立超时。打洞失败、UDP 不可用或 P2P 链路中断只结束当前尝试，由任务操作层自动重试；不会在一次失败后直接切中继。
6. 界面提供“公网流量转发”复选框，默认不勾选。未勾选时任何情况下都只重试 P2P，不连接 `/relay/ws`；勾选后，同一任务累计两次 P2P 尝试失败（建立失败或传输中断），后续尝试改用公网中继。中继失败也继续自动重试中继。
7. 打洞成功时界面显示“P2P 直连”；使用中继时显示“公网流量转发”，并在每次任务操作首次进入中继时提醒一次。

打洞使用自建 UDP 协议和 KCP（ARQ、流模式、重传），没有 WebRTC。UDP 被阻断、对称 NAT 或端口受限 NAT 时，只有用户勾选“公网流量转发”才会使用中继。打洞只覆盖 IPv4；中继依赖 TCP/WSS。

### 加密

- 应用数据在 KCP/中继之上统一经过 AES-256-GCM 记录层。每个任务生成独立的 X25519 临时密钥对，共享密钥用 HKDF-SHA256 按方向派生收发密钥。
- 静态密钥只有服务端初始化生成的两个角色密码；TLS 私钥来自证书目录；任务内的 X25519 密钥每次临时生成，不落盘。
- 每个文件分片再做 SHA-256 校验；哈希不匹配不会推进断点。
- 服务器只转发信令和中继密文。控制面元数据（文件名、大小、路径、地址等）对服务器可见；服务器持有登录密码并协调公钥交换，属于可信组件，不防服务器被攻陷后的主动中间人。
- 生产部署必须使用 TLS（WSS）；否则控制数据和任务密钥可能被链路中间人获取。

### 文件任务与断点续传

- 同一时间只执行一个任务。Windows 勾选文件后点击对应传输按钮；目录只用于进入，实际只传输勾选的文件。
- `fileId = SHA-256(源角色 + 绝对源路径 + 文件大小 + 修改时间)`。源文件变化会产生新身份，不沿用旧断点。
- 数据流：`file_begin` → 接收方返回 `resume{offset}` → 按 10 MiB 分片（最后一片可更小）发送序号、SHA-256 与负载 → 接收方校验、写入、`fsync`、原子更新状态后 `chunk_ack` → 发送端按“分片结束停滞”设置等待（默认 100 ms）→ 全部完成并核对大小后原子改名为正式文件。
- 分片间隔在收到每个 `chunk_ack` 后生效，包括最后一个分片确认之后；设为 `0` 关闭。Windows 前端设置的值会随任务请求传给发送端，因此 Windows→Ubuntu 和 Ubuntu→Windows 都按 Windows 端的设置发送；修改后从下一次任务尝试（含自动重试）开始生效，当前尝试不变。
- 接收端在 `receive_dir/.p2p-tmp/` 保存临时文件，在 `state_dir` 保存 JSON 状态；状态只在数据落盘后推进。续传时把临时文件截断到已确认偏移，不信任未确认字节。
- 取消、对端离线、传输中断都不删除临时文件和状态。再次发起包含相同 `fileId` 的任务即可续传；源文件被修改后则会重新传输。
- 接收端只写入自己的 `receive_dir`，自动清洗文件名（包括 Windows 非法字符、保留名、尾随点空格），重名生成 `name (1).ext`，不覆盖已有文件。
- 传输中途链路断开（包括 NAT 端口重置）会保留断点并自动重试：每次尝试重新协商密钥/打洞，文件 `fileId` 不变，接收方从已确认分片续传。暂时性失败按 1、2、4、8、16、30 秒退避；等待服务器重连或 Ubuntu 上线不计入 P2P 失败次数。用户取消、认证失败、源文件变化和本地写盘/校验等永久错误不会自动重试。

## Windows 界面说明

- 顶部显示服务器连接状态、Ubuntu 在线状态、当前传输方式和最终模式。
- 左侧“本机 · Windows”、右侧“远端 · Ubuntu”；路径栏可直接输入，点击“前往”；“主页/上级/刷新”用于导航；双击目录进入。
- 文件行有复选框，勾选状态在切换目录后保留。只能勾选文件，目录只用于进入。
- 左侧底部“传输到 Ubuntu →”把左侧已选文件发给 Ubuntu；右侧底部“← 传输到 Windows”把 Ubuntu 上已选文件拉回本机。
- 下方任务区显示当前文件、总进度、速度、文件和字节数、P2P/中继模式，以及自动重试的尝试次数、等待原因和上次错误。取消会同时停止当前尝试和等待中的重试；等待退避时“重试上次”变为“立即重试”。成功后清除来源侧选择。
- 任务区提供“公网流量转发”复选框：默认不勾选，只允许 P2P；勾选后才允许在 P2P 重试失败后使用公网中继。选择写入 `state/prefs.json`，下次启动沿用。传输中取消勾选会立即中止当前中继尝试并回到仅 P2P 重试。
- 任务区提供“分片结束停滞”数值输入框，单位为毫秒，默认 `100`，可输入 `0–60000`；`0` 表示关闭。每个 10 MiB 分片收到 `chunk_ack` 后，发送端暂停指定时间再继续，正在等待的分片可被取消操作立即打断。设置保存在 `state/prefs.json`，对下一次任务尝试（含自动重试）生效；它只作为发送节奏控制，不替代带宽限制或网络 QoS。
- 速度按本次任务实际新传输的字节计算（不把断点续传已有的部分算进去），显示任务平均速率：`约 X Mbps（Y MB/s）`。进度按 10 MiB 分块更新，因此界面不会用很短的瞬时窗口把分块突发误算成高速。
- 首次真正切换到公网流量转发时弹出一次说明框，并在任务区保留提示；同一任务操作的后续自动重试不会重复弹窗。

## fail2ban

服务器 systemd 单元名为 `p2p-server.service`。安装 fail2ban 后：

```bash
sudo apt-get install -y fail2ban
sudo install -m 644 deploy/fail2ban/filter.d/p2p-server.conf /etc/fail2ban/filter.d/p2p-server.conf
sudo install -m 644 deploy/fail2ban/jail.d/p2p-server.local /etc/fail2ban/jail.d/p2p-server.local
sudo systemctl restart fail2ban
sudo fail2ban-client status p2p-server
```

参考阈值：`maxretry=5`、`findtime=10m`、`bantime=1h`，封禁 TCP 8443。请按实际监听端口修改 `port`。过滤器的 `journalmatch` 指向 `p2p-server.service`，如果改了 unit 名需同步修改。认证失败日志示例如下：

```text
time=2026-12-19T12:34:56.789-05:00 level=WARN msg=AUTH_FAILURE ip=203.0.113.7 role=windows endpoint=control reason=bad_proof
```

项目自带用于验证过滤器的样例日志 `deploy/fail2ban/test-auth.log`。安装 fail2ban 后可运行：

```bash
sudo fail2ban-regex deploy/fail2ban/test-auth.log /etc/fail2ban/filter.d/p2p-server.conf
```

预期结果为 2 条 `AUTH_FAILURE` 命中、1 条普通连接日志未命中。

**注意：** 上面的参考配置假定客户端直接连接服务器 TLS 端口。若服务器前有 Nginx/Caddy 等反向代理，服务器看到的源地址是代理 IP，直接套用该 jail 会封错对象。应把 fail2ban 放在代理侧（基于代理真实 IP 日志），或按代理日志另行编写过滤器；服务端 jail 不能单独解决真实 IP 问题。

## 可选：Docker 运行服务器

`deploy/Dockerfile` 与 `deploy/docker-compose.yml` 仍提供容器示例，但它不是上述一键部署的主流程。它使用手工准备的 `deploy/server.json`（字段与 `init` 生成的 `configs/server.json` 相同）和容器内证书路径，例如 `/etc/p2p-transfer/certs/...`。Compose 使用 `network_mode: host` 保留 UDP 和客户端真实地址。容器以非 root 用户运行，配置与私钥必须对该 uid（65532）可读；Docker 部署的 fail2ban 需要按容器日志方式单独接入。

## 配置参考

### `configs/project.json`

由 `./p2p-transfer set-root` 生成，记录：

| 字段 | 说明 |
| --- | --- |
| `root` | 项目绝对路径 |
| `public_host` | 证书覆盖、客户端连接的域名或 IP |
| `listen` | 服务器 TCP/TLS 监听地址，默认 `0.0.0.0:8443` |
| `udp_listen` | UDP 注册/打洞监听地址，默认 `0.0.0.0:3478` |
| `cert_source_dir` | 宝塔证书目录；为空时使用手工 `certs/` |
| `cert_sync_seconds` | 证书同步间隔，默认 60 秒 |

### `configs/server.json`

由 `./p2p-transfer init` 生成，使用现有服务器配置结构：

| 字段 | 说明 |
| --- | --- |
| `listen` | 控制/中继 WebSocket 监听地址 |
| `tls_cert` / `tls_key` | 证书链与私钥的绝对路径 |
| `windows_password` | 服务端为 Windows 角色生成的随机密码 |
| `ubuntu_password` | 服务端为 Ubuntu 角色生成的随机密码 |
| `udp_listen` | UDP 注册/打洞监听地址 |
| `udp_public_host` | 客户端连接的 UDP 公网主机名/IP |
| `public_host` | 证书主机名校验和对外地址 |
| `cert_sync` | `{source_dir, interval_seconds}`，宝塔证书源与同步间隔 |
| `log_file` | 事件日志路径；空则只写 stderr/journal |
| `log_level` | 默认 `info` |

### 客户端 `client.json`

客户端包根目录的 `client.json` 由服务端生成：

| 字段 | 说明 |
| --- | --- |
| `server_url` | 例如 `https://p2p.ikaros.love:8443` |
| `password` | 该客户端自己的角色密码 |
| `ca_cert` | 自签名/私有 CA 时是包内 `certs/ca.pem`；宝塔公共 CA 时为空 |
| `receive_dir` | 包内 `received/` |
| `state_dir` | 包内 `state/` |
| `p2p_timeout_seconds` | 每次 P2P 尝试的建立超时，默认 12 |
| `p2p_keepalive_seconds` | P2P 确认后的认证保活间隔，默认 5，范围 1–60 |
| `p2p_idle_timeout_seconds` | 多久收不到合法入站包判定 P2P 失效，默认 20，至少为保活间隔的 3 倍，上限 600 |
| `allow_relay` | 公网转发默认权限，默认 `false`；Windows 界面复选框会覆盖它并写入 `state/prefs.json` |
| `force_relay` | 已废弃，仅为旧配置兼容：没有显式 `allow_relay` 且该值为 `true` 时视为允许公网转发，不再表示“强制只用中继” |

相对路径按配置文件所在目录解析。

Windows 界面的“公网流量转发”和“分片结束停滞”偏好保存在 `state/prefs.json`，不写入 `client.json`。分片间隔偏好默认 `100`，范围 `0–60000`；没有已保存的偏好时使用这个默认值，显式保存的 `0` 表示关闭。任务请求中的 `chunk_delay_ms` 字段缺失或为 `0` 都按不暂停处理，因此没有该字段的旧 Windows 客户端发起的任务保持原有无停顿行为，新版 Windows 客户端则总是发送当前界面值。分片停顿由发送端执行：Windows→Ubuntu 的停顿由 Windows 发送端直接执行，不依赖 Ubuntu 版本；Ubuntu→Windows 的停顿需要 Ubuntu 客户端也升级到支持该字段的版本，旧 Ubuntu 会忽略该字段。

> 策略升级：Windows 一次传输内累计两次 P2P 尝试失败（打洞失败或传输中断）后，下一次尝试才使用公网中继；前提是 `allow_relay` 为 `true` 或用户在界面勾选。未启用时客户端不会主动连接 `/relay/ws`，界面也会持续提示当前仅在使用 P2P 自动重试。

## 安全说明

- 角色密码由服务端 `crypto/rand` 生成，只写入 `configs/server.json` 和各自客户端配置；`init` 不把密码打印到终端。
- 服务端配置和私钥使用 `0600`；不要把服务器配置目录、`certs/privkey.pem` 或 `logs/` 放进公开仓库、公开 URL 或客户端包。
- 服务器目录在宝塔站点根目录下时，Nginx 只保留证书续签路径，禁止直接 HTTP 访问项目目录。
- 服务端日志不记录密码、文件内容或正常文件传输过程；日志文件仍然包含登录 IP、角色、证书和错误摘要，按 `0600` 保护。
- 两个客户端包各自只包含本端密码，服务端会同时生成它们；不要把两端密码合并到同一个客户端包。
- 生产必须启用 TLS；`ca_cert` 仅用于信任私有 CA/自签名证书。证书更新推送不改变信任根，客户端始终按公共 CA 或长期根 CA 校验证书。
- 宝塔证书目录需要服务端运行用户可读；不要把私钥复制到客户端包或日志。
- 随机 UDP 会话 cookie 经 WSS 下发，UDP 注册端口本身不承担密码认证明文。
- 文件数据在传输时加密；文件名、大小、路径等任务元数据对服务器可见。
- 仅开放服务器 TCP 信令/中继端口 + UDP 协调端口；客户端不监听端口。
- fail2ban 不会替代 TLS 和强密码，也不防 DDoS。建议服务器只开放上述端口，并通过云安全组限制管理访问。

## 排障

| 现象 | 处理 |
| --- | --- |
| `configs/project.json not found` | 先在项目根目录运行 `./p2p-transfer set-root`。 |
| `missing certs/fullchain.pem` | 未发现/未同步到证书。检查宝塔证书目录和 `cert_source_dir`；手工模式按 `certs/README.md` 放入证书后重试 `init`。 |
| `sync cert source ...` | `cert_source_dir` 指向的宝塔证书目录不可读、缺少文件或证书/私钥不匹配；确认宝塔续签任务和目录权限。 |
| `certificate does not cover ...` | 证书 SAN 不包含 `configs/project.json` 的 `public_host`；换用覆盖该域名的证书，或用 `set-root -domain` 改成证书覆盖的主机名。 |
| `certificate chain is not trusted ...` | 公共 CA 证书确认系统时间/根证书；私有 CA 把根证书放到 `certs/ca.pem` 或宝塔证书目录的 `ca.pem`。 |
| 证书续期后仍显示旧证书 | 检查宝塔续签任务是否更新了证书文件、`cert_source_dir` 是否为该目录、服务端用户是否有读取权限；查看 `logs/server.log` 的证书同步/加载事件。 |
| 客户端没有记录证书更新推送 | 旧客户端包可能不支持通知；客户端仍会正常使用续期后的公共 CA 证书。需要通知记录时更新一次客户端包。 |
| 重复 `init` 报已存在 | 这是防止意外轮换密码；确认后使用 `./p2p-transfer init -force`。 |
| Windows 显示“认证失败” | 使用新生成的客户端包，不要混用旧配置；服务器配置文件中的角色密码与客户端包应当一致。 |
| Windows 显示“角色槽位已占用” | 同一角色已有一个客户端在线；关闭另一个 Windows 客户端或等待旧连接断开。这不是 fail2ban 的认证失败。 |
| `服务器：连接中…` 一直不消失 | 检查 DNS、TLS 证书、服务器 8443/TCP 入站规则和系统时间。 |
| Ubuntu 离线 | Ubuntu 客户端是否在运行、是否能访问服务器；查看其标准输出或服务日志。 |
| Windows 仍显示“Ubuntu：在线”，但目录加载失败 | 对端可能刚掉线；刷新或稍等 `peer_status` 更新。 |
| 勾选后仍长时间只显示 P2P 自动重试 | 连续两次 P2P 尝试失败后才会切换中继；若仍不切换，检查是否已真正勾选“公网流量转发”、`state/prefs.json` 是否可写，以及日志中的 P2P 错误分类。 |
| 未勾选却出现公网中继 | 检查 Windows 客户端勾选状态和 `state/prefs.json`；旧配置中的 `force_relay=true` 且没有显式 `allow_relay` 也会被视为允许。把 `allow_relay` 设为 `false` 并在界面取消勾选。 |
| 一直自动重试、始终不完成 | 未勾选时这是预期行为（只会 P2P）；查看“上次错误”和 Ubuntu 是否在线。勾选“公网流量转发”后，P2P 两次失败会切中继。永久错误（源文件变化、本地写盘失败等）不会自动重试。 |
| 打洞失败但界面不再自动切中继 | 新版本默认禁止公网转发；需要勾选“公网流量转发”。同时检查服务端与两端客户端是否都已升级到支持新字段的版本。 |
| 打断后没有续传 | 确保客户端包内 `state/` 未清空、临时文件所在磁盘未更换，且重新选择的是同一个未修改的文件。 |
| 取消/失败后无法立刻重试 | 对端还在清理上一个任务时可能短暂拒绝；等界面显示失败/取消、对端在线后重试。 |
| fail2ban 不生效 | 确认服务器由 systemd 的 `p2p-server.service` 启动、日志进入 journal、端口与 jail 的 `port` 一致；代理场景需在代理侧做封禁。 |
| Windows 窗口未显示 | 本程序使用原生窗口，不打开浏览器；确认进程在运行并未被杀毒软件拦截。 |

## 已知限制

- 仅支持文件，不支持目录递归传输；同一时刻一个任务。
- 仅 IPv4 打洞。未勾选“公网流量转发”时，打洞失败或链路中断只会自动重试 P2P。
- 单个 Windows 和一个 Ubuntu 身份；没有多用户/多租户。
- 自动重试按任务操作进行，不跨应用重启恢复；断点文件保存在 `state/` 和 `.p2p-tmp/`，重启后需重新选择同一文件发起。两端同时更换 NAT 映射且旧地址全部失效时，需要等本次尝试判失效后重新打洞。
- 不提供 Web/浏览器界面，不实现 STUN/ICE/TURN，不使用 WebRTC。
- 中继服务器能看到控制面元数据；由于服务器协调密钥交换，不能防御被攻陷服务器的主动中间人。
- 若客户端修改了源文件的元数据（大小/修改时间），会视为新文件，旧断点不会被复用。
- Windows 客户端是单实例语义由服务器槽位保证；同时运行两个 Windows 客户端时，后启动者不会获得连接。

## 构建与测试

要求 Go 1.26.2 或更新版本（`go.mod` 会声明工具链；首次构建时 Go 可能自动下载对应工具链）。

```bash
go mod download
go test ./...
bash scripts/build.sh       # Linux/macOS/Git Bash
# 或 Windows PowerShell（若执行策略禁止本地脚本，使用下面的绕过方式）：
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

构建产物是 `dist/p2p-transfer/` 统一目录，包含：

- `p2p-transfer`（linux/amd64 管理/启动器）
- `p2p-transfer.exe`（windows/amd64 原生 GUI 客户端）
- `bin/p2p-server`、`bin/p2p-ubuntu`（linux/amd64）
- `certs/README.md`、`configs/README.md`、`deploy/`、`README.md`

`dist/` 是构建产物，已在 `.gitignore` 中忽略，不会被 git 跟踪；修改任何 Go 源码后必须重新运行上面的构建脚本，直接复制旧的 `dist/p2p-transfer/` 不会带上新代码。重新构建后请核对其中二进制的时间戳和哈希，再上传部署。

Windows 资源清单 `cmd/windows-client/app.manifest` 已随项目提供，`cmd/windows-client/rsrc_windows_amd64.syso` 已生成；若缺失，构建脚本会用 `rsrc` 重新生成（需要网络下载构建工具）。

测试覆盖：

- 密码挑战应答与错误日志、双角色槽位限制、中继会话 token 校验；
- 服务端初始化的绝对路径、域名推导、证书/私钥/主机名校验、随机密码、客户端包隔离、`-force` 轮换；
- 宝塔证书源同步、证书/私钥匹配校验、无效源保留旧证书、无重启热加载、可选 CA 同步；
- 客户端证书更新通知的链校验、有效期匹配和不修改信任根；
- 服务端登录/槽位日志、证书推送日志、传输成功不写日志而失败/取消写摘要日志；
- 本机回环上的 P2P 双向传输（超过一个 10 MiB 分片）、取消后续传、零字节文件、远端目录浏览；
- 自动重试与公网转发策略：无 UDP 时未勾选只重试 P2P、不产生中继配对，勾选后在两次 P2P 失败后中继完成，等待期间开启开关可立即继续；重试循环白盒测试覆盖退避、P2P 失败计数、源文件身份保持；
- NAT 保活：新来源地址经 HMAC 认证后更新 P2P 路由，未认证来源被拒绝；空闲 watchdog 会使阻塞中的 KCP 流返回明确错误；
- 续传偏移白盒测试：预置 10 MiB 已提交前缀后继续传输 21 MiB 源文件，验证前缀未被重发；
- AEAD 记录层的往返、篡改和错误密钥检测；文件名清洗/重名、目录过滤、文件标识；
- 分片结束停滞设置默认值、范围校验、与中继偏好的合并持久化、旧偏好兼容、每个已确认分片后的等待与取消打断、自动重试使用新的设置值。

## 附录：密码学依据、安全链条、适用范围与安全注意事项

本附录按当前代码实现整理，用于部署、审计和交接时快速判断项目“保护了什么、依赖什么、没有保护什么”。这里说明的是实现事实和信任边界，不构成独立安全审计或合规认证。

### 1. 密码学依据

项目使用 Go 标准库提供的密码学原语，没有自行实现分组密码、椭圆曲线或认证标签算法：

| 安全目标 | 实现 | 参数与说明 |
| --- | --- | --- |
| 控制/中继链路保密、服务端身份校验 | TLS + WSS | 服务端最低 TLS 1.2，实际版本由 TLS 协商。客户端用系统信任根校验证书链和 `server_url` 主机名；配置了 `ca_cert` 时把该 CA **追加**到系统根，而不是替换系统根。不支持证书固定（pinning），也没有客户端证书。`init` 生成的配置使用 `https://`，但客户端协议层仍接受 `ws/http` 用于本地开发/测试，部署时必须避免。 |
| 角色认证，密码不在网络中传输 | HMAC-SHA256 挑战应答 | `init` 用 `crypto/rand` 为 Windows、Ubuntu 各生成 32 字节随机密码（64 个十六进制字符），两者必须不同。服务端和客户端各生成 32 字节随机 nonce，证明输入由 `p2p-auth-v1`、`side`、`role`、`server_nonce`、`client_nonce` 以竖线分隔拼接，以角色密码为 HMAC 密钥。客户端先证明自己，服务端再返回 `server_proof` 供客户端验证；角色和双方 nonce 都参与输入，不能重放旧应答。服务器必须以明文保存密码才能计算校验值，因此这是共享秘密认证，不是 PAKE。 |
| 角色限制与中继准入 | 随机 bearer 凭据 + 槽位 | 每个已认证控制会话获得随机的 16 字节 UDP 注册 cookie 和 24 字节中继 `relay_token`。每个角色只允许一个控制会话；中继连接除密码外还必须携带当前控制会话的 token。cookie 和 token 是持有即可使用的随机凭据，不是独立密码，也不是文件数据加密密钥。 |
| 任务载荷密钥协商 | X25519 + HKDF-SHA256 | 每次任务尝试生成临时 X25519 密钥对，只保留在进程内存；双方公钥通过已认证的控制通道交换。共享秘密以**任务尝试 ID** 为 salt，分别用 `p2p-transfer/v1/windows-to-ubuntu`、`p2p-transfer/v1/ubuntu-to-windows`、`p2p-transfer/v1/punch` 三个 info 标签经 HKDF-SHA256 派生三个 32 字节密钥。Windows 以第一个方向作为发送密钥、第二个作为接收密钥，Ubuntu 反过来。公钥没有单独的签名；其身份依赖控制通道和服务器。 |
| 文件与协议记录保密、完整性 | AES-256-GCM | KCP 和中继之上都使用同一个记录层。单条记录明文最多 32 KiB；12 字节 nonce 为 4 字节零加 64 位大端递增序号，收发方向各自维护从 0 开始的序号。4 字节记录长度头不参与 GCM 的 AAD，长度异常或认证失败会终止读取。该层假设底层可靠且保持顺序，不支持乱序或多路复用；每次重试重新协商密钥并建立新的记录流。 |
| P2P 打洞与保活认证 | HMAC-SHA256 | 使用 HKDF 分离出的 `punch` 密钥认证探测、响应、保活和确认，消息绑定类型、P2P 会话 ID、随机数或序号，因此未持有任务共享密钥的来源不能伪造合法响应或更新对端地址。 |
| UDP 注册 | 随机 cookie 能力凭据 | UDP 注册报文携带控制通道下发的 16 字节 cookie，服务器据此记录来源地址；该注册报文本身没有额外 MAC 或加密，只用于 NAT 映射登记。它不承担文件载荷的保密或认证，打洞探测则有单独的 HMAC。 |
| 中继保密 | WSS + 端到端 AEAD | 两端各自与服务器认证并进入 `/relay/ws` 配对，配对后服务器只转发二进制 WebSocket 消息。转发的是已经由 AES-256-GCM 保护的任务记录，服务器不能通过中继读取文件正文；但仍能看到连接和流量元数据。 |
| 文件分片完整性 | SHA-256 | 每个 10 MiB 逻辑分片（最后一片可更小）携带自己的 SHA-256；接收端先校验散列，再写入临时文件、`fsync`、推进状态并发送确认。全部接收后核对大小，再在接收目录内原子改名为正式文件。项目没有发送端签名的全文件内容摘要；`fileId` 是角色、绝对源路径、大小和修改时间计算的**断点身份**，不是内容哈希或来源证明。 |
| 证书续期 | 热加载 + 现有信任根校验 | 服务端校验并热加载新证书，随后向在线客户端发送 `server_cert_update` 通知。客户端只把通知中的证书链按原有系统根/可选 CA、主机名和有效期再次校验，不修改信任根。私有 CA 的根更换或信任锚变化仍需要更新客户端包。 |

这种分层的依据是：TLS 解决控制链路保密和服务端身份，HMAC 挑战应答解决角色准入且不需要在线路上发送共享密码，临时 X25519 让任务密钥不依赖服务器的长期私钥，AES-GCM 同时提供载荷保密和完整性，分片 SHA-256 服务于断点续传时的可验证推进。它们各自的假设和局限见下文，不能互相替代。

随机密码、nonce、cookie、token、任务/会话标识和 X25519 密钥均由 `crypto/rand` 或标准库的安全随机源产生，没有使用 `math/rand`。临时 X25519 私钥和派生的载荷密钥不写入配置、日志或磁盘；代码没有做运行内存的显式清零，端点进程被攻占或内存被转储时仍可能取得密钥。

### 2. 安全链条与信任假设

一次正常传输的安全链条如下：

```text
TLS 校验服务端证书与主机名
  → WSS 内完成双方 HMAC 角色认证并占用角色槽位
  → 认证后的控制通道交换任务信息和 X25519 公钥
  → 双方派生独立的收发 AES-256-GCM 密钥
  → P2P（UDP 探测 + KCP）或公网中继（WSS）承载 AEAD 记录
  → 逐分片 SHA-256 校验、fsync 状态、确认、最终改名
```

各环节的关键事实：

1. **先 TLS，后应用认证。** 客户端不会在证书链或主机名校验失败时继续连接；WSS 建立后才进行挑战应答。挑战应答同时校验客户端和服务器，服务器校验失败时返回认证错误，客户端收到错误密码拒绝后停止自动重试；槽位占用使用 4403，不记为密码错误。
2. **服务器是认证中心和密钥协调者。** 认证成功后的控制通道用于下发 UDP 地址/cookie/中继 token，并转发任务开始、目录浏览、任务公钥、P2P 候选地址、任务取消/失败等信令。服务器在 TLS 终端处能看到这些控制内容，也能看到中继连接的密文大小和时序。
3. **任务密钥双方独立派生。** 每次任务尝试都由两端各自生成临时 X25519 密钥，经控制通道交换公钥后各自计算共享秘密。服务端下发随机 16 字节 P2P 会话 ID 供打洞/保活认证使用；任务载荷密钥的 HKDF salt 是任务尝试 ID，两者不能混用。
4. **两条数据路径使用同一记录层。** P2P 路径先完成经 HMAC 认证的打洞探测，再在 UDP 上运行 KCP；中继路径通过认证后的 `/relay/ws` 配对。两者都在上层套用 AES-256-GCM 记录层。重试是新任务尝试：重新生成 X25519 密钥、重新协商，文件 `fileId` 和已确认的断点才被继承。
5. **接收端把“已确认”定义为“已校验且已同步落盘”。** 分片哈希不匹配不会写入状态推进；状态在 `fsync` 之后更新，断点恢复时按已确认偏移截断临时文件。接收端只写 `receive_dir` 下的临时文件/最终文件，清洗文件名，并在目标名已被占用时生成新名字而不覆盖。
6. **中继回退受客户端策略控制。** 默认只允许 P2P；只有 `allow_relay`/界面开关允许且同一任务累计两次 P2P 失败后，才尝试中继。正常协议下由发起端按本地策略决定是否尝试中继，服务器没有“强制中继”字段；但被攻陷的服务器可以篡改认证后的信令并制造 P2P 失败。

#### 谁能看到什么

| 观察位置 | 可见内容 |
| --- | --- |
| 服务端（正常运行时） | 明文角色密码（保存在服务器配置中）、登录 IP/角色/认证成败、控制面任务和目录浏览元数据（路径、文件名、大小、修改时间、fileId、方向、任务 ID 等）、临时公钥、候选地址、中继密文及其大小/时序、证书同步和错误摘要。它拿不到正常会话的 X25519 私钥、AES 密钥或 P2P 文件正文。 |
| 已认证对端 | 被传输文件的内容和任务元数据，以及协议允许的目录列表；两端各自运行账号能读取的本地文件。对端不是仅凭“服务器看不到”就变成可信的。 |
| 网络旁观者 | WSS 上的控制信令和中继流量由 TLS 保护；P2P 数据记录由 AES-256-GCM 保护，打洞/保活由 HMAC 保护。仍能看到 IP、端口、连接关系、包数量、包大小和时序等流量特征，无法仅凭这些信息保证匿名性。 |
| 本机高权限者/进程 | 能读取该账号可访问的角色配置、临时文件、状态文件、已接收文件和客户端日志；端点失陷时所有传输加密都可被绕过。 |

**安全结论与边界：**

- 在服务器诚实、两端系统和账号可信、角色密码与信任根未泄露、生产使用有效 WSS 的前提下，本项目能防止不知道角色密码的网络主体读取或篡改传输中的文件，并限制非认证主体进入对端通信。
- 服务器不是零知识组件。它知道两个角色密码、能看到任务/目录元数据，并处在 X25519 公钥交换的信路上。它若被攻陷并主动替换公钥或信令，可以分别与两端建立会话并中转/解密载荷；客户端没有脱离服务器的独立对端身份认证。项目**不声称抗已攻陷服务器的主动中间人**。
- 每次任务尝试的新 X25519 密钥且不落盘，意味着后续仅泄露角色密码不足以从被动录制的历史流量恢复当时的载荷密钥；这不保护会话期间已失陷的端点，也不能抵御当时已经参与或攻陷的服务器。
- 逐分片 SHA-256 用于传输完整性和断点数据一致性，不是发送方签名；持有任一角色凭据的对端可以冒充该角色参与协议并访问该角色被允许的数据，文件内容仍应按不可信输入处理。

### 3. 适用范围

**覆盖的设计目标：**

- 单个公网服务器协调一个 Windows 角色和一个 Ubuntu 角色，仅供这两个受信端点之间传文件。
- 仅传输普通文件，不递归传输目录；同一时刻一个任务。文件按 10 MiB 分片校验，接收端支持断点续传、文件名清洗和不覆盖已有文件。
- 控制面使用 WSS 认证；载荷在 P2P（IPv4 UDP/KCP）或 TCP/WSS 中继上使用任务级 AES-256-GCM；UDP 打洞/保活有独立 HMAC 认证。
- 服务端只记录登录、槽位、证书、错误、中继和失败/取消摘要，不记录正常文件传输成功过程；密码不会打印，也不写入正常传输日志。
- Windows 客户端没有浏览器、WebView 或本地 HTTP 界面；客户端不提供入站管理端口，但仍会为 P2P 主动绑定 UDP 套接字。

**明确不提供或不在保证范围内：**

- **元数据保密/匿名性**：文件名、大小、路径、目录列表、任务标识、候选地址、连接 IP 和时间等不由应用层端到端加密；服务器可见，流量分析者可观察通信特征。
- **抗恶意服务器**：服务器是认证和密钥协调的可信方，能主动中间人；本设计没有独立于服务器的对端公钥认证。
- **端点安全**：不防木马、键盘记录、内存转储、共享账号、被攻陷的系统、恶意管理员或本机其他进程；不提供静态存储加密、安全删除或备份加密。
- **访问控制粒度**：没有多用户/多租户，也没有“只允许访问某个目录”的白名单。Ubuntu 端会按运行账号权限响应目录浏览，范围不受 `receive_dir` 限制；持有 Windows 角色密码的人可以冒充该角色发起协议请求。因此角色密码实际上授予该角色客户端可用的文件和网络能力。
- **可用性防护**：认证失败重试停止和 fail2ban 只是登录保护；服务端不做应用层限速、抗 DDoS、磁盘配额或总传输大小上限。一个已认证对端原则上可以通过大量/超大文件耗尽接收磁盘，单次任务最多选择 2000 个源文件并不等于有总容量限制。
- **内容与来源真实性**：不做病毒/恶意文件扫描，不验证文件是否来自预期业务方，不把分片哈希当作数字签名；对端身份最终依赖角色凭据和服务器。
- **身份生命周期**：没有每用户账号、设备身份、MFA、细粒度撤销或密钥恢复。角色密码由 `init -force` 成对轮换并使现有客户端配置失效；服务器配置被读取即可冒充对应角色。
- **传输之外**：没有客户端/服务器软件更新签名或内置自动更新，证书更新推送不是软件更新；发行包二进制和升级文件必须通过可信渠道获取并核对。
- **其他网络能力**：不实现 WebRTC/ICE/STUN/TURN，不做目录传输，不承诺 IPv6 打洞；服务端 `/healthz` 是无需认证的固定健康检查响应，不应承载任何业务数据或当作身份验证。

### 4. 安全注意事项

1. **部署必须使用 HTTPS/WSS。** 不要以 `ws://` 或明文 TCP 对外提供控制/中继。确认 `client.json` 的 `server_url` 是 `https://`，证书覆盖该主机名且在有效期内；使用私有 CA 时随客户端包分发正确的 `ca.pem`。项目没有证书固定，因此要保护客户端安装目录，防止攻击者改写 CA 信任文件。证书续期后先检查客户端信任根仍然适用，再依赖热加载；根 CA 更换必须重新分发客户端。
2. **把角色密码当作身份凭据保护。** 不要让 `configs/server.json`、`clients/`、`certs/privkey.pem` 进入公开仓库、公开 URL、Nginx 静态目录或聊天工具；两端客户端包各只含自己角色的密码。Unix 下确认服务端配置、客户端配置为 `0600`，Windows 下确认客户端目录的 NTFS ACL 仅允许运行账号和管理员访问。不要手工把随机生成的角色密码改成可猜测口令：HMAC 挑战应答可被离线猜测，随机 32 字节密码是抗猜测的核心。怀疑泄露时用 `init -force` 轮换并重新分发两端配置；不要只替换一端。
3. **最小权限运行，限制可被远程浏览的数据。** README 中出现的 `User=root` 只是便于照做的示例，生产不应把它当作推荐配置；应使用专用低权限账号，并把 Ubuntu 客户端可读目录限制在业务需要范围。目录浏览由 Ubuntu 客户端按服务账号权限执行，不会因为文件不在 `received/` 就不可见。Windows 也应使用受限桌面账号。部署磁盘配额并监控接收目录；`received/`、`.p2p-tmp/` 和 `state/` 都按不可信但敏感的数据保护，取消/失败不会自动删除临时文件。
4. **保护日志、状态和备份。** 服务端日志包含 IP、角色、任务标识、证书和错误摘要；客户端调试日志还可能含文件名、路径、候选地址和中继开关状态。日志、`state/`（含临时路径/最终路径）、私钥备份和打包后的客户端都属于敏感资产，应按 `0600`/受限 ACL 保存并设置保留期限。备份服务端配置和私钥时应加密或放在受限位置；升级/回滚时不要误把旧客户端包分发给错误角色。
5. **收缩网络暴露面。** 只对所需客户端放行 TCP 信令/中继端口（默认 8443）和 UDP 协调端口（默认 3478）；不要依赖 Fail2ban 替代 TLS、强密码或访问控制。Nginx/宝塔只保留证书续签路径，禁止访问 `configs/`、`certs/`、`clients/`、`logs/`。若使用反向代理或端口转发，必须在能看到真实客户端 IP 的一侧配置 fail2ban；服务端直接看到的代理 IP 不能正确封禁。fail2ban 不防 DDoS，服务器仍应使用云安全组/防火墙限制来源。
6. **保护本机传输与接收边界。** 接收端只保证文件名是单个安全路径分量、冲突不覆盖，不做杀毒；不要把 `receive_dir` 指向系统目录、启动目录或其他高权限数据目录。客户端和服务器都应校验可执行文件、部署包的来源与哈希；项目没有自带的签名分发或安全自动更新机制。
7. **保持协议版本和密钥使用方式一致。** 应用层认证前缀、HKDF 标签和记录格式属于固定协议约束；不要在单端修改参数、复用/持久化任务密钥，或在同一条可靠有序流之外复用记录层。升级时服务端和两端客户端按前文“升级到新版本”同步验证，避免混用不兼容的协议版本。

### 5. 上线前核对清单

- [ ] `server.json` 与每个 `client.json` 的地址、端口、证书路径正确；其中 `server_url` 使用 `https://`。
- [ ] 证书链、主机名和有效期通过校验；私有 CA 只在必要客户端包内带 `ca.pem`，服务器私钥未进入客户端包。
- [ ] 服务端配置、客户端配置、状态目录、日志和备份只有运行账号及管理员可读。
- [ ] 两端客户端包只含本角色密码；Ubuntu 使用非 root 专用账号，接收目录有磁盘配额。
- [ ] 入站只开放所需 TCP/UDP 端口；Nginx 不公开项目配置、证书、日志和客户端目录。
- [ ] fail2ban 已按实际日志来源验证；代理场景的封禁在真实 IP 侧实施。
- [ ] 备份与日志保留策略已确认；取消/失败产生的临时文件和状态不会被误当作可公开数据。
- [ ] 已用一次小文件传输、一次错误密码和一次断开续传验证连接、认证、完整性、错误日志与回退行为。
