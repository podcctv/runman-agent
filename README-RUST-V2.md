# runman-agent

Runman 节点 agent（Rust 重写版）。它在宿主机上直接运行系统容器（完整的 Debian / Alpine，带 systemd 或 OpenRC 与 sshd），通过 `proto/agent.proto` 的 gRPC 长连接接受 Narwhal Cloud 平台的管理。协议与原 Go 版 agent 完全兼容，平台无需任何改动。

两种运行模式：

- **独立模式**（没有平台 Token，默认）：不连接平台，作为独立的切鸡服务使用。实例的开通、删除、重装、端口转发、WireGuard 独立 IP 都在节点自带的面板里管理。
- **平台模式**（设置了平台下发的 Token）：由 Narwhal Cloud 平台管理，面板只做查看和日常运维。

Token 只由平台生成，agent 和安装器从不自行生成。

只面向**全新安装**的节点，不接管旧版 agent 的 Podman / Incus / cloud-hypervisor 实例。设计与实测结论见 [DESIGN.md](DESIGN.md)。

## 功能

- **系统容器运行时**：每个实例独立的 user namespace（UID 段互不重叠）、cgroup v2 资源限制、按套餐大小的 ext4 磁盘、共享只读镜像模板；创建约 0.3 s，实例内 reboot 自动重启，`/dev/net/tun` 可用。
- **资源监控**：每分钟记录每个实例的 CPU、内存、磁盘占用、磁盘读写与 IOPS、网络流量与包速、连接数（已建立的 TCP 连接取自实例自己的 socket 表，UDP 流取自宿主机 conntrack，含实例主动发起的连接，不含实例内部回环）与对端 IP 数，存在本地 SQLite（`<data_dir>/metrics.db`，分钟级数据保留 48 小时，10 分钟汇总保留 30 天）。面板「监控」页按最近 5 分钟 / 1 小时 / 24 小时的平均值给实例排序并标出异常，便于发现滥用；每个实例都可以看历史图表。
- **Podman Watcher 只读库存**（Rust v2.0.4 起）：运行中的实例额外报告有界的 overlay upperdir 指标，包括普通文件逻辑字节、普通文件数和所有唯一 upperdir 项的已分配块。符号链接不跟随、硬链接只计一次；遍历不完整、超过 50,000 项或实例代次变化时整组指标不可用。逻辑文件字节和已分配块是不同口径，不等同 Podman `SizeRw`。
- **网络**：NAT4、端口转发（含新建实例自动分配的 SSH 端口；每个实例默认最多 20 条，TCP 与 UDP 合计，可在面板「设置」里修改）、实例间隔离与防地址伪造、上下行限速、流量统计；IPv6 支持 `none` / `snat` / `subnet`（同链路 /64 经 NDP 代理或路由前缀）。
- **WireGuard 独立 IP**：宿主机内核 WireGuard，独立 IPv4/IPv6 直接配在实例 `eth0` 上，出站、入站、监听都用它；私钥不进实例。
- **管理面板**（`:8792`）：节点概览、实例操作、浏览器终端、rfw 防火墙规则、Token 轮换。
- **自愈**：被其他工具清掉的 nftables 规则、被删除的实例网卡会自动恢复。
- **自更新**：从 fork 的 Rust v2 GitHub Release 下载，只安装校验和正确且能运行的版本。

## 安装

要求：Debian 12+ / Ubuntu 22.04+（推荐 Debian 13），内核 ≥ 5.19，systemd 与 cgroup v2，KVM 虚拟机或物理机（不能在 LXC / OpenVZ 容器里运行）。

```bash
curl -fsSL https://github.com/podcctv/runman-agent/releases/download/continuous-rs/install.sh -o install.sh
bash install.sh                                  # 独立模式
bash install.sh --token '<平台下发的 Token>'      # 接入平台
```

安装完成后会打印面板地址和登录密码（只在首次安装时打印）。常用参数：

| 参数 | 说明 |
|---|---|
| `--token TOKEN` | 平台下发的 Token；省略则以独立模式运行 |
| `--web-listen 127.0.0.1:8792` | 面板只监听本机，通过 `ssh -L` 访问（推荐公网节点使用）。默认的 `0.0.0.0:8792` 同时监听 IPv4 和 IPv6，没有 IPv6 的主机只监听 IPv4 |
| `--ipv6 auto\|none\|snat\|subnet` | 首装默认 `auto`。上联网卡同一 /64 有多个静态公网地址时，先用 `snat` 并提示核对地址池。其他情况按探测结果选模式，没有 IPv6 默认路由时用 `none` |
| `--ipv6-prefix CIDR --ipv6-uplink IFACE` | 手工指定 `subnet` 前缀；前缀在上联链路时指定网卡以启用 NDP 代理 |
| `--ipv6-pool IP,IP,...` | 可选的精确 IPv6 地址池，按实例槽位顺序分配；池中地址数量限制可用容器槽位。重跑时传入 IPv6 参数会更新现有配置并保留备份，不传则保留原配置 |
| `--bandwidth MBPS` | 修正上报给平台的带宽（默认上报测速结果，见下文） |
| `--no-rfw` / `--rfw-iface IFACE` | 不安装 rfw / 指定 rfw 保护的网卡 |
| `RUNMAN_IMAGE_BASE_URL=URL` | 安装/升级时覆盖默认 Runman feed；已有的自定义地址会保留 |

- **升级**：重新运行 `install.sh` 即可，配置保持不变；默认也会自动更新。
- **卸载**：`bash install.sh --uninstall`（节点上还有实例时拒绝执行）；`--uninstall --purge` 会连同全部实例和数据一起删除。
- **忘记面板密码**：`echo '新密码' | runman-agent set-password`。
- **接入或断开平台**：`runman-agent set-token '<Token>'` / `runman-agent set-token --clear`，然后执行 `systemctl restart runman-agent`；也可以在面板「设置」里操作（立即生效）。节点上已有本地实例时接入平台要谨慎：平台会删除它数据库里没有的实例。

- **节点带宽**：agent 首次启动时向 Cloudflare 测速一次，之后不再自动测速（8 路并发，每个方向两轮取较好的一轮，最多约 800 MB），把上下行中较小的值上报平台，平台据此限制可售套餐的带宽上限。测速可能偏低，可以在面板「设置 → 节点带宽」里修正：可以改成任意更低的值，最高为测速结果的 2 倍；需要重新测速时点面板里的「重新测速」，或在节点上执行 `runman-agent speedtest`（之后重启 agent 生效）。
- **流量重置**：两种方式，在面板「设置 → 流量统计」中切换，立即生效，当前周期已用的流量会保留到新的重置时间：
  - 统一重置日（`traffic_reset_mode = "fixed"`，默认）：所有实例在每月 `traffic_reset_day` 号 00:00 清零（默认 1 号）；
  - 按创建日（`"creation"`）：每个实例在每月与创建时相同的日期和时刻清零，29–31 号创建的在短月份改为月末。

  时区由 `traffic_timezone` 指定（默认 `+00:00`，国内节点一般设成 `+08:00`）。重装系统保留创建时间和已用流量，不会重置额度。

配置文件为 `/etc/runman-agent/config.toml`，全部配置项见 [config.example.toml](config.example.toml)。

### 供应商只分配了若干独立 IPv6

同一 /64 内的其他地址可能属于别的用户。先核对供应商清单，保留宿主机的管理地址和服务地址。只将确认交给容器的地址从宿主机当前网卡及开机网络配置中移出。即使地址已标为 `deprecated`，宿主机仍持有它。安装器会拒绝显式传入仍由宿主机持有的池地址，不会自动解绑。

例如，宿主机保留 `2001:db8:1::1`，另有三个已交给容器的同链路地址。用实际前缀、地址和网卡名替换下例中的文档示例值。

```bash
bash install-rust-v2.sh --ipv6 subnet --ipv6-prefix 2001:db8:1::/64 \
  --ipv6-uplink eth0 --ipv6-pool 2001:db8:1::2,2001:db8:1::3,2001:db8:1::4
runman-agent doctor
```

- 同链路地址需要指定上联网卡以启用 NDP 代理。由上游路由到宿主机的前缀在首次配置时省略 `--ipv6-uplink`。
- 容器按从 0 开始的固定编号取地址。若最高编号为 10，至少要提供 11 个地址，包括已停止实例的编号及中间空位。重排列表会改变现有容器的地址。
- 重装时不传网络参数或指定 `--ipv6 auto` 会保留现有配置。重设 `subnet` 时，未指定的地址池及上联网卡沿用原设置。若要改成整段分配或移除代理，请先确认供应商路由，再显式编辑 `[network]`。选择 `none` 或 `snat` 会清空地址池。
- 查看 `doctor` 的 `network.ipv6_warnings` 和启动日志。宿主机有默认 IPv6 路由但未开启容器分配、同段多地址未配置精确池、池地址和宿主地址重叠时，系统会提示核对。检查只读，不会改动网卡。

## 发布与自更新

Rust v2 源码现已合入 `main`。Rust 代码更新会发布到独立的 `continuous-rs`；`rust-v*` tag 发布正式 Rust 版本。Go 版保留根目录 `install.sh` 和 `continuous` 发布通道，两个运行时及更新通道互不覆盖。Rust 安装脚本位于仓库根目录 `install-rust-v2.sh`，Release 中仍以 `install.sh` 文件名提供。默认安装与自更新地址均指向 Rust v2 的 `continuous-rs`。每次发布包含：

- `runman-agent-linux-amd64`、`runman-agent-linux-arm64`（静态 musl 二进制）
- `install.sh`
- `migrate-go-state.py`（Go 容器清单/快照辅助程序）
- `runman-update-guard.sh`（systemd 更新守卫）
- `SHA256SUMS`

节点从 fork 的 GitHub Release 下载，校验 SHA-256、ELF 架构和 `--version` 后再暂存更新。运行新版前保留上一版本，由 systemd 守卫确认运行时初始化和面板监听，启动失败会恢复上一版本，并在面板显示失败版本的摘要。同一失败版本会被跳过。首次启用守卫需要重新运行 Rust 安装器。本地编译的版本不会自动更新。

发现新版后随机延迟 0–6 小时再应用，以免整批节点同时重启。面板支持立即检查并安装。

当前自更新实现边界和目标的分阶段升级方案见 [自动更新流程设计](AUTO_UPDATE_DESIGN.md)。

常规 Rust 安装不会接管 Go 配置、数据库或 Podman/Incus 实例。Go fork 安装器的 Rust v2 子菜单 **2** 可启动有损的 clean-rebuild 迁移：保留受支持的主机/面板设置、实例 UUID/资源/运行状态和端口转发，在健康核验后删除旧容器根文件系统。它不保留客体文件、应用、IP、WireGuard 和挂载卷关联；删除阶段开始后无法承诺完整回滚。开始前先读 [Go 到 Rust v2 迁移计划](MIGRATION_GO_TO_RUST_V2.md) 并备份关键数据。此迁移会复用现有平台主机标识和 Token，且先停用 Go agent，避免两个 agent 同时协调同一节点。迁移成功并确认旧实例删除后，会自动执行 7 天日志/缓存清理；只有盘点确认没有其他容器、数据卷或 rootless Podman 数据时，才尝试清除旧 Podman/Incus 服务。Docker 不会被选中、不运行 `autoremove`；Rust 实例所需的 `lxcfs` 会保留。

### 容器管理命令

在节点执行 `sudo runman-agent instance` 打开交互菜单。输入容器序号后，可查看配置、日志和端口转发，也可启动、停止、重启或备份已关停的容器。

```bash
sudo runman-agent instance list
sudo runman-agent instance list --json
sudo runman-agent instance inspect <UUID>
sudo runman-agent instance logs <UUID>
sudo runman-agent instance stop <UUID>
sudo runman-agent instance create --image alpine --cpus 2 --memory-mib 1024 --disk-gib 10
sudo runman-agent instance port add <UUID> --host-port 22022 --guest-port 22
sudo runman-agent instance backup <UUID>
sudo runman-agent instance backups
sudo runman-agent instance restore <备份ID>
```

命令通过本机 Unix socket 访问正在运行的 Agent，关闭 Web 面板后也可以使用。平台托管节点可查询实例和执行启停；创建、修改端口转发、备份与恢复走独立模式权限。

### 实例备份与恢复

在独立模式面板关停实例后点「备份」。备份包含基础镜像、实例磁盘、规格和端口转发，保存在 `<data_dir>/backups/<备份 ID>/`。备份目录含客体凭据和应用数据，应由宿主机管理员保管。跨同架构节点迁移时，将可信的完整备份目录以 root 权限复制到目标节点的备份目录。

点「恢复到新实例」后会得到新的 UUID 和 IP，实例保持关机。空闲的宿主机端口会保留，占用端口会重新分配，面板会显示结果。WireGuard 绑定、独立 IP 和监控历史需另行处理。清理备份通过宿主机管理备份目录。


## 实例镜像

默认镜像源为 `https://alpine-incus-base.428048.xyz/runman`。它由本项目配套的
`alpine-base` 镜像站发布，供 Rust v2 新装、Go→Rust 迁移和后续新实例使用。该路径提供
Runman feed：`images.json` 和带版本号的 `rootfs-alpine-<arch>-<serial>.tar.zst`；Incus
使用的 `streams/v1` / `rootfs.squashfs` 继续保留，两种格式共存。不要把 Incus 的
`streams/v1` 子目录直接配置为 `image_base_url`。

Runman 节点启动时和每 6 小时同步一次镜像。每个镜像校验文件大小与 SHA-256；清单中的
`serial` 每次 rootfs 内容变化都必须变化。新实例使用同步到节点的最新 Alpine 版本，已有
实例仍使用创建时的 rootfs。面板当前不提供镜像源编辑入口；重装或升级时可通过环境变量覆盖：

```bash
export RUNMAN_IMAGE_BASE_URL=https://mirror.example.com/runman
bash install.sh
```

安装器会把旧的内置 GitHub 镜像源迁移到当前默认源，保留已配置的其他自定义源；迁移前会将
原配置备份为 `config.toml.before-image-source.<UTC时间>`。显式设置
`RUNMAN_IMAGE_BASE_URL` 时，该值优先应用。配置修改后 Agent 重启并立即同步。

默认 Runman feed 由配套 `alpine-base` 发布流水线从经过 OpenSSH 版本门禁的 Alpine rootfs 生成，支持 amd64 和 arm64；默认 feed 只发布 Alpine，Debian 不会出现在新装节点的镜像列表中。Rust 仓库里的 `images/build.sh` 和 `.github/workflows/images.yml` 仍保留，可生成包含 Alpine 与 Debian 的通用 Runman feed；该仓库的 Alpine 构建会先升级所有包，并要求 `openssh-server` 精确匹配当前安全基线 `10.3_p1-r2`，否则 CI 拒绝发布。升级 Alpine OpenSSH 安全基线时，也要同步更新这些构建门禁；需要时可用 `RUNMAN_IMAGE_BASE_URL` 将节点指向该通用 feed。

通用 feed 中的 Debian / Alpine 镜像包大小如下；默认自建 feed 目前只发布 Alpine：

| 镜像 | 压缩包 | 解压后 | 128 MB 实例开机后的内存 |
|---|---|---|---|
| Debian 13 | 31 MB | 136 MB | 9 MB |
| Alpine 3.24 | 7 MB | 25 MB | 2 MB |

本地构建：`sudo bash images/build.sh debian amd64 dist`（需要 mmdebstrap 和 zstd，且必须在目标架构上运行）。

### 自定义镜像

在面板的「镜像」页可以在线构建自定义镜像：选一个基础镜像，写一段 shell 脚本（例如 `apt-get install -y nginx`）。节点会用基础镜像启动一台临时实例（2 核 / 2 GB / 20 GB，可联网，不出现在实例列表里也不上报平台），以 root 执行脚本（`set -e`，最长 1 小时），清理包缓存、SSH 主机密钥和 machine-id 后保存为新镜像，临时实例随后删除。构建日志可实时查看。

- 同一 ID 重新构建会生成新版本，新实例使用新版本，已有实例不受影响；
- 删除自定义镜像后不能再用它创建实例，文件在没有实例使用后自动清理；
- 自定义镜像的 ID 就是平台下发的 `os_image`，平台模式下也可以直接使用；
- 同时只运行一个构建，agent 重启会中断构建并清理临时实例。

### 启用/停用与排序

面板「镜像」页可以调整镜像顺序、停用不想提供的镜像（官方和自定义均可），设置保存在 `<data_dir>/images/settings.json`：

- 心跳上报给平台的 `os_images` 只包含已启用的镜像，并按面板中的顺序排列，平台在下一次心跳（约 15 秒内）更新；
- 停用的镜像不能再用于新建或重装实例（平台下发的命令会被拒绝），已有实例不受影响，仍可作为自定义镜像的基础镜像；
- 至少保留一个已启用的镜像（空列表在协议中表示「未变化」，平台会继续展示旧列表）；
- 未排序的镜像（例如新同步的官方镜像）排在已排序镜像之后。

## 容器防滥用策略

`GET /v1/firewall/readback` 的 `abuse` 字段按地址族列出容器转发防滥用链、`FORWARD` 跳转和每条规则的包数、字节数。`in_sync` 表示链和规则与当前策略一致。关闭策略后为 `disabled`，缺少规则或跳转为 `drifted`，同名链没有 Agent 的归属标记时为 `unowned`，无法读取内核规则时为 `unavailable`。规则未变化时，周期对账保留命中计数。

主机防火墙策略的 `abuse` 对象需要显式填写容器桥接接口 `interfaces`。Go 与 Rust 均支持独立开启 `smtp`，按 TCP 目标端口 25、465、587、2525 拒绝容器出站 SMTP。可选的 `observe_mining` 和 `observe_bt` 分别启用明文 Stratum、BitTorrent 握手和 DHT 请求特征计数。观察项只记录包数和字节数，依赖内核 `xt_string`，仅检查单包内有界的可见特征。启用或关闭时沿用主机防火墙策略修订号递增的规则。

## 开发

在节点执行 `sudo runman-agent doctor` 可查看服务、cgroup v2、网桥、nftables、RFW API 和平台传输层连通状态。命令以 JSON 输出，诊断平台连通性时不发送 Token。

```bash
cargo test                      # 单元、协议一致性（模拟平台）、面板测试；macOS 上也可运行
cargo zigbuild --release --target x86_64-unknown-linux-musl   # 静态二进制
```

运行时相关代码只在 Linux 上编译。需要 root 的集成测试会创建真实实例（首次运行要下载约 300 MB 镜像）：

```bash
sudo cargo test --release --test runtime_linux -- --ignored --test-threads=1
# 可选：RUNMAN_TEST_IMAGE_URL=http://127.0.0.1:8998  使用本地构建的镜像（images.json 所在目录）
# 可选：真实 /64 与 WireGuard 绑定
#   RUNMAN_TEST_V6_PREFIX=2001:db8:1:2::/64 RUNMAN_TEST_V6_UPLINK=eth0
#   RUNMAN_TEST_WG_CONFS=/root/wg4.conf,/root/wg6.conf   （wg-quick 格式）
```

测试使用独立的网桥、网卡前缀和 nftables 表，可以和正在运行的 agent 共存。

本地联调可以用模拟平台：`cargo run --example mock_platform -- 127.0.0.1:50051`，把 agent 的 `platform_url` 指向 `http://127.0.0.1:50051`，然后在标准输入里输入 `create <uuid> debian <密码>` 等命令（见 `examples/mock_platform.rs` 文件头）。

## 目录

```
proto/agent.proto     与平台共用的协议（不要修改）
src/platform/         gRPC 会话、命令执行、控制台路由
src/runtime/          容器运行时：supervisor、镜像、网络、WireGuard、流量统计、资源采样
src/history.rs        资源历史（SQLite）
src/web/              管理面板（ui.html 内嵌进二进制）
src/updater.rs        自更新
src/detect.rs         IPv6 模式探测（install-rust-v2.sh 使用）
install-rust-v2.sh    Rust v2 安装 / 升级 / 卸载
```
