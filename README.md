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

systemd 示例使用 `User=p2p`。请让运行服务端的用户能读取 `configs/server.json`、宝塔证书目录和 `certs/privkey.pem`，并能写入 `certs/` 和 `logs/`；最简单的是用同一个用户执行 `set-root` / `init`，或者初始化后把相应所有权/权限交给该服务用户。真实路径或运行用户不同时，请对应修改 unit 文件。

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

### 6. Nginx 只保留证书续签

项目放在 `/www/wwwroot/p2p.ikaros.love/p2p-transfer`，里面的 `configs/`、`certs/`、`clients/`、`logs/` 含服务器配置、TLS 私钥、角色密码和日志。不要让宝塔站点把它们作为静态文件暴露。

- 删除 `p2p.ikaros.love` 的反向代理项目；应用不通过 Nginx 转发。
- Nginx 仅保留宝塔自动续签所需的 ACME challenge 路径（通常是 `/.well-known/acme-challenge/`），其他路径返回 404/拒绝。
- 可按 `deploy/nginx/baota-cert-renewal-only.conf` 配置；如果宝塔已经生成自己的 ACME challenge location，保留它，不要用新文件覆盖掉续签配置。
- 现有 `deploy/nginx/p2p-transfer-deny.conf` 仍可作为额外的 `/p2p-transfer/` 禁止访问规则。

Nginx 的 80/443 只用于证书续签，P2P 服务仍直接监听 8443/TCP 和 3478/UDP。客户端包请从宝塔文件管理器或 SCP 下载。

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
2. 任务建立后，两端经控制通道交换临时 X25519 公钥，并各自上报本地候选地址；服务器在对端都准备好后下发 `p2p_info`（会话 ID 与对端候选）。
3. 两端用共享密钥派生的 HMAC 密钥认证打洞探测包，向每个候选探测；收到自己随机数的有效响应后确认路径。确认后在同一 UDP 套接字上启动 KCP 可靠流。
4. Windows 侧为每次任务设定总超时（`p2p_timeout_seconds`，默认 12 秒）。超时、UDP 不可用、没有候选或探测失败时，发送 `relay_switch`，两端连接 `/relay/ws` 走公网中继。
5. 打洞成功时界面显示“P2P 直连”；回退时界面显示“打洞失败，已切换到公网中继”，并弹出一次提醒。

打洞使用自建 UDP 协议和 KCP（ARQ、流模式、重传），没有 WebRTC。UDP 被阻断、对称 NAT 或端口受限 NAT 时走中继。打洞只覆盖 IPv4；中继依赖 TCP/WSS。

### 加密

- 应用数据在 KCP/中继之上统一经过 AES-256-GCM 记录层。每个任务生成独立的 X25519 临时密钥对，共享密钥用 HKDF-SHA256 按方向派生收发密钥。
- 静态密钥只有服务端初始化生成的两个角色密码；TLS 私钥来自证书目录；任务内的 X25519 密钥每次临时生成，不落盘。
- 每个文件分片再做 SHA-256 校验；哈希不匹配不会推进断点。
- 服务器只转发信令和中继密文。控制面元数据（文件名、大小、路径、地址等）对服务器可见；服务器持有登录密码并协调公钥交换，属于可信组件，不防服务器被攻陷后的主动中间人。
- 生产部署必须使用 TLS（WSS）；否则控制数据和任务密钥可能被链路中间人获取。

### 文件任务与断点续传

- 同一时间只执行一个任务。Windows 勾选文件后点击对应传输按钮；目录只用于进入，实际只传输勾选的文件。
- `fileId = SHA-256(源角色 + 绝对源路径 + 文件大小 + 修改时间)`。源文件变化会产生新身份，不沿用旧断点。
- 数据流：`file_begin` → 接收方返回 `resume{offset}` → 按 10 MiB 分片（最后一片可更小）发送序号、SHA-256 与负载 → 接收方校验、写入、`fsync`、原子更新状态后 `chunk_ack` → 全部完成并核对大小后原子改名为正式文件。
- 接收端在 `receive_dir/.p2p-tmp/` 保存临时文件，在 `state_dir` 保存 JSON 状态；状态只在数据落盘后推进。续传时把临时文件截断到已确认偏移，不信任未确认字节。
- 取消、对端离线、传输中断都不删除临时文件和状态。再次发起包含相同 `fileId` 的任务即可续传；源文件被修改后则会重新传输。
- 接收端只写入自己的 `receive_dir`，自动清洗文件名（包括 Windows 非法字符、保留名、尾随点空格），重名生成 `name (1).ext`，不覆盖已有文件。
- 传输中途链路断开不会热切换中继：任务失败并保留断点，重试时重新尝试打洞，再失败则自动中继。

## Windows 界面说明

- 顶部显示服务器连接状态、Ubuntu 在线状态、当前传输方式和最终模式。
- 左侧“本机 · Windows”、右侧“远端 · Ubuntu”；路径栏可直接输入，点击“前往”；“主页/上级/刷新”用于导航；双击目录进入。
- 文件行有复选框，勾选状态在切换目录后保留。只能勾选文件，目录只用于进入。
- 左侧底部“传输到 Ubuntu →”把左侧已选文件发给 Ubuntu；右侧底部“← 传输到 Windows”把 Ubuntu 上已选文件拉回本机。
- 下方任务区显示当前文件、总进度、速度、文件和字节数、P2P/中继模式。失败或取消时保留选择，可点击“重试上次”；成功后清除来源侧选择。
- 速度按本次任务实际新传输的字节计算（不把断点续传已有的部分算进去），显示任务平均速率：`约 X Mbps（Y MB/s）`。进度按 10 MiB 分块更新，因此界面不会用很短的瞬时窗口把分块突发误算成高速。
- 打洞失败时弹出一次说明框，同时任务区常驻“打洞失败，已切换到公网中继”；之后继续通过中继完成传输。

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
| `p2p_timeout_seconds` | 默认 12 |
| `force_relay` | 默认 `false`，仅诊断时设为 `true` |

相对路径按配置文件所在目录解析。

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
| 始终使用公网中继 | UDP 3478 被防火墙/云安全组阻断、NAT 为对称/端口受限类型，或 `udp_public_host` 错误；可先用 `force_relay` 验证中继链路，再检查 UDP。 |
| 打断后没有续传 | 确保客户端包内 `state/` 未清空、临时文件所在磁盘未更换，且重新选择的是同一个未修改的文件。 |
| 取消/失败后无法立刻重试 | 对端还在清理上一个任务时可能短暂拒绝；等界面显示失败/取消、对端在线后重试。 |
| fail2ban 不生效 | 确认服务器由 systemd 的 `p2p-server.service` 启动、日志进入 journal、端口与 jail 的 `port` 一致；代理场景需在代理侧做封禁。 |
| Windows 窗口未显示 | 本程序使用原生窗口，不打开浏览器；确认进程在运行并未被杀毒软件拦截。 |

## 已知限制

- 仅支持文件，不支持目录递归传输；同一时刻一个任务。
- 仅 IPv4 打洞；打洞失败自动中继。
- 单个 Windows 和一个 Ubuntu 身份；没有多用户/多租户。
- 不自动恢复正在传输中的 P2P/中继断线，需要重试（但断点保留）。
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

Windows 资源清单 `cmd/windows-client/app.manifest` 已随项目提供，`cmd/windows-client/rsrc_windows_amd64.syso` 已生成；若缺失，构建脚本会用 `rsrc` 重新生成（需要网络下载构建工具）。

测试覆盖：

- 密码挑战应答与错误日志、双角色槽位限制、中继会话 token 校验；
- 服务端初始化的绝对路径、域名推导、证书/私钥/主机名校验、随机密码、客户端包隔离、`-force` 轮换；
- 宝塔证书源同步、证书/私钥匹配校验、无效源保留旧证书、无重启热加载、可选 CA 同步；
- 客户端证书更新通知的链校验、有效期匹配和不修改信任根；
- 服务端登录/槽位日志、证书推送日志、传输成功不写日志而失败/取消写摘要日志；
- 本机回环上的 P2P 双向传输（超过一个 10 MiB 分片）、中继回退、取消后续传、零字节文件、远端目录浏览；
- 续传偏移白盒测试：预置 10 MiB 已提交前缀后继续传输 21 MiB 源文件，验证前缀未被重发；
- AEAD 记录层的往返、篡改和错误密钥检测；文件名清洗/重名、目录过滤、文件标识。
