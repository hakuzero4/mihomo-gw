# mihomo-gw

[![Build and Publish Docker Image](https://github.com/hakuzero4/mihomo-gw/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/hakuzero4/mihomo-gw/actions/workflows/docker-publish.yml)

一体化旁路由 Docker 镜像：基于 **Mihomo (`redir-host` + `sniffer` 零 Fake-IP 架构)**、内置 **Zashboard**、全功能 **Golang + 单页控制台运维面板** 与 **MCP Streamable HTTP (`2025-03-26`) 服务端**，专注透明代理、防污染 DNS、Docker/NAS 混合代理接入与主路由协同。

---

## 界面预览

### 1. 网关总览与实时体检（亮色 / 深色双主题）
实时监控吞吐趋势、近 24 小时分流占比、关键目标与镜像站 TTFB 延迟对比、容器资源趋势与 5 端口健康检查。

| 亮色控制台 | 深色控制台 |
| :---: | :---: |
| ![总览与体检亮色](docs/screenshots/01-overview.png) | ![总览与体检暗色](docs/screenshots/05-dark-mode.png) |

### 2. 订阅、透明 `.mrs` 规则模板与地区分流
支持多订阅管理、按关键词自动生成地区测速组、查看并自定义每个分流模块对应的 `.mrs` 规则集与策略组出口，支持 FlClash / Clash Verge 风格 JS 覆写脚本（内置 `goja` 引擎沙箱试运行）。

![订阅与规则定制](docs/screenshots/02-rules.png)

### 3. YAML 配置高亮、全文搜索与快照 Diff 回滚
离线内置 CodeMirror 5 语法高亮与搜索工具条（支持 `Ctrl/Cmd+F` 全文扫描、高亮全部命中、上/下跳转与区分大小写），保存前自动执行 `mihomo -t` 预检、生成快照，并支持行级 Diff 对比与一键回滚。

![YAML 高亮与全文搜索](docs/screenshots/03-config-search.png)

### 4. HTTP / SOCKS5 混合代理 (`:7890`) 与 TProxy 网络拓扑
一处集中管理 7890 混合代理开关、`allow-lan`、可选鉴权账密与快捷接入命令，查看生效中的 `nftables` 表结构与 AI Agent MCP 接入配置。

![网络与 7890 混合代理](docs/screenshots/04-network-mixed.png)

---

## 核心特性

- **零 Fake-IP 架构与纯 IP 加密 DNS**：DNS 默认启用 `enhanced-mode: redir-host` 与域名 `sniffer`，国内直连与海外 DoH 默认均采用纯 IP 加密上游，避免污染与伪造网段引发局域网路由/日志排查困扰。
- **离线内置资源，冷启动零超时**：镜像打包时内置 `mihomo` 内核、Zashboard 静态资源、`GeoIP.dat` / `GeoSite.dat` / `Country.mmdb` 与 11 个默认 `.mrs` 规则集，首次启动自动初始化至 `/data`，无需在无外网环境下等待拉取。
- **一键运维与安全兜底**：面板每次变更前自动运行 `mihomo -t` 校验并创建快照；异常配置自动拒绝写入并可一键回滚；透明代理提供「紧急清理规则（回退直连）」按钮。
- **7890 混合代理可控**：支持在线开启/关闭 `:7890`（关闭时写入 `mixed-port: 0` 释放监听）、切换 `allow-lan` 以及配置局域网可选鉴权，动态生成 `http://`、`socks5://` 与 `export` 命令。
- **内嵌 MCP 服务端**：面板同端口提供 `/mcp`（Streamable HTTP `2025-03-26`），内置 12 个运维工具（状态巡检、DNS 探测、策略组切节点、订阅/规则/Hosts 增删改与重载），导出配置时严格脱敏订阅链接与代理鉴权凭证。

---

## 运行条件与系统要求

`mihomo-gw` 支持两种运行模式，对宿主机环境的要求不同，部署前请按需确认：

| 项目 | 生产旁路由模式 (`ENABLE_TPROXY=true`) | 安全隔离 / 代理模式 (`ENABLE_TPROXY=false`) |
|---|---|---|
| **CPU 架构** | `linux/amd64`（x86_64） | `linux/amd64`（x86_64） |
| **宿主机系统** | Linux（推荐 Debian / Ubuntu / Alpine / NAS 等现代内核） | 任意支持 Docker 的 Linux 主机（含 macOS / Windows Docker Desktop） |
| **Linux 内核版本与模块** | 建议内核 `>= 5.10`，需加载 **`nf_tables`**、**`nft_tproxy`**、**`nf_socket_ipv4`**（及可选 IPv6 对应模块） | 无特殊内核模块要求 |
| **宿主机 `sysctl` 参数** | **必须开启 IPv4 转发** `net.ipv4.ip_forward=1`；同网段旁路由建议设置 `net.ipv4.conf.all.send_redirects=0` 与 `net.ipv4.conf.default.send_redirects=0` | 无要求 |
| **Docker 网络模式** | **必须**使用 `network_mode: host` | 标准 `bridge` 网络 + `ports` 端口映射即可 |
| **Docker Capabilities** | **必须**授予 `NET_ADMIN`、`NET_RAW`（用于下发 `nftables table inet mihomo_gw` 与 `ip rule`/`ip route` 策略路由） | **无需任何特权或 `NET_ADMIN`** |
| **对宿主机网络影响** | 容器启动时自动挂载宿主机网络命名空间的 `table inet mihomo_gw` 与策略路由（同时接管局域网 `prerouting` 与宿主机自身出站 `output`，并自动注入 `routing-mark: 255` (`0xff`) 彻底防环路），停止时自动清理回退直连 | 仅向外暴露配置与代理端口，不改动宿主机防火墙与路由表，可与其他代理服务并行共存 |

### 生产模式宿主机一键自检命令

```bash
# 1. 检查内核转发是否开启（输出应为 1）
sysctl net.ipv4.ip_forward

# 2. 检查 nftables 与 TProxy 内核模块是否可用
sudo modprobe nf_tables nft_tproxy nf_socket_ipv4 2>/dev/null || true
lsmod | grep -E 'nf_tables|nft_tproxy|nf_socket'

# 3. 建议写入 /etc/sysctl.d/99-mihomo-gw.conf 持久化
cat << 'EOF' | sudo tee /etc/sysctl.d/99-mihomo-gw.conf
net.ipv4.ip_forward = 1
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
EOF
sudo sysctl --system
```

> **提示**：若宿主机上已运行其他透明代理（如原有的 `sing-box`、`mosdns`、`clash` 等），请先使用 `ENABLE_TPROXY=false`（参考 [`docker-compose.test.yml`](docker-compose.test.yml)）以隔离端口测试或仅作为 `7890` 代理 / `53` DNS 使用，避免抢占同一 `53` 端口或 TProxy 标记冲突。

---

## 端口与环境变量说明

### 暴露端口清单（共 5 个核心端口）

| 容器内端口 | 协议 | 用途说明 | 测试隔离映射示例 |
|---|---|---|---|
| `7777` | TCP | 定制运维 Web 面板 & `/mcp` Streamable HTTP 接口 | `17777:7777` |
| `9090` | TCP | Mihomo RESTful Controller API 与内置 Zashboard (`/ui`) | `19090:9090` |
| `7890` | TCP / UDP | HTTP / SOCKS5 混合代理口（可在面板随时开关及设置鉴权） | `17890:7890` |
| `53` | TCP / UDP | Mihomo 防污染 DNS (`redir-host`) | `15353:53` |
| `7896` | TCP / UDP | `nftables` Prerouting TProxy 透明代理接收口（仅 `ENABLE_TPROXY=true` 时使用） | 无需对外映射 |

### 环境变量

| 变量名 | 默认值 | 说明 |
|---|---|---|
| `DATA_DIR` | `/data` | 容器内所有持久化数据的根目录 |
| `PANEL_PORT` | `7777` | 运维面板与 `/mcp` 的容器内监听端口 |
| `ENABLE_TPROXY` | `false` | 是否启用透明代理 `nftables` 挂载（生产旁路由设为 `true`） |
| `EXTERNAL_PANEL_PORT` | 同 `PANEL_PORT` | 对外展示/拼接在 MCP 示例与标题中的宿主机面板端口 |
| `ZASHBOARD_PORT` | `9090` | 面板侧栏「打开 Zashboard」链接使用的外部端口 |
| `EXTERNAL_MIXED_PORT` | `7890` | 面板接入卡片显示的外部混合代理端口 |
| `EXTERNAL_DNS_PORT` | `53` | 对外展示的 DNS 端口 |
| `MCP_TOKEN` | *空（免密）* | 可选；设置后访问 `/mcp` 必须携带 `Authorization: Bearer <token>` |
| `TZ` | `Asia/Shanghai` | 容器时区 |

---

## 数据持久化与目录挂载

**强烈建议始终挂载 `- ./data:/data`（或指定宿主机持久化路径 `/opt/mihomo-gw/data:/data`）。**

容器运行时产生和修改的**全部有状态数据**均统一保存在 `/data` 中，升级镜像重建容器时只要保留该目录，所有配置即可无损继承：

```text
/data
├── panel/
│   └── state.json              # 面板全部状态（订阅源、规则模板、置顶规则、Hosts、DNS/7890 参数、JS 脚本）
├── mihomo/
│   ├── config.yaml             # 最终编译生成的 mihomo 生效配置
│   ├── proxy_providers/        # 拉取缓存的订阅节点文件
│   ├── rules/                  # .mrs 规则集缓存（首次启动自动从镜像内置种子初始化）
│   ├── geoip.dat / geosite.dat / country.mmdb
│   └── ui/                     # Zashboard 前端文件（支持面板在线更新覆盖）
├── snapshots/                  # 配置快照索引与历史 YAML 备份（用于 Diff 对比与回滚）
└── bin/
    ├── mihomo                  # 当前运行的 mihomo 二进制
    └── backups/                # 内核升级保留的最近 3 个历史版本
```

- **不挂载会怎样**：`Dockerfile` 中声明了 `VOLUME ["/data"]`，若运行时不显式绑定目录，Docker 会自动分配匿名卷；虽然 `docker restart` 不受影响，但重建或升级容器时新容器会绑定空匿名卷导致订阅、规则与历史快照全部丢失。
- **备份与迁移**：停止容器后直接打包宿主机 `./data` 目录即可完成完整迁移。

---

## 快速开始

### 方式一：生产旁路由部署（推荐，使用 GHCR 官方镜像）

直接使用仓库内置的 [`docker-compose.prod.yml`](docker-compose.prod.yml)：

```bash
mkdir -p mihomo-gw && cd mihomo-gw
curl -fsSLO https://raw.githubusercontent.com/hakuzero4/mihomo-gw/main/docker-compose.prod.yml
cp docker-compose.prod.yml docker-compose.yml

# 确认宿主机已开启 net.ipv4.ip_forward=1 后启动
docker compose up -d
```

启动后访问：
- **运维控制面板**：`http://<宿主机IP>:7777/`
- **Zashboard 选节点**：`http://<宿主机IP>:9090/ui`

### 方式二：安全隔离 / 端口测试部署（零宿主机入侵）

使用 [`docker-compose.test.yml`](docker-compose.test.yml) 以 `ENABLE_TPROXY=false` 启动，不占用 `53`/`7890`/`7777` 默认端口，也不触碰宿主机 `nftables`：

```bash
docker compose -f docker-compose.test.yml up -d
# 测试面板: http://<宿主机IP>:17777/
# 混合代理: http://<宿主机IP>:17890
```

> **关于拉取 GHCR 镜像**：`ghcr.io/hakuzero4/mihomo-gw:latest` 由 GitHub Actions 自动构建。如果初次建包后提示未授权，请仓库管理员在 GitHub 页面进入 **Packages -> mihomo-gw -> Package settings -> Change visibility -> Public**。

### 方式三：本地从源码构建镜像

环境要求：Go `>= 1.24`（见 [`go.mod`](go.mod)）、Docker、`bash`、`curl`、`gzip`、`unzip`、`python3`。

```bash
git clone https://github.com/hakuzero4/mihomo-gw.git
cd mihomo-gw

# 1. 下载构建所需的离线资源（mihomo 内核、Zashboard、GeoData、11 个 .mrs）
bash scripts/prepare-assets.sh amd64

# 2. 静态交叉编译 Linux amd64 后端二进制
mkdir -p build
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-s -w" -o build/mihomo-gw ./cmd/mihomo-gw

# 3. 构建镜像
docker build --platform linux/amd64 -t mihomo-gw:latest .
```

---

## 主路由与客户端接入要点

### 1. 主路由（如 RouterOS / OpenWrt）零改造配合方案
- **DNS 分流**：主路由 DHCP/DNS 上游指向 `<旁路由IP>:53`，由 `mihomo` 按 `geosite:cn` 与白名单分流至国内纯 IP DoH 与海外代理 DoH，**不生成 Fake-IP**。
- **流量分流（`ENABLE_TPROXY=true`）**：主路由维护国内 IP 地址表直接出公网（如 `pppoe-out1`），仅将非 CN IP 流量通过策略路由网关指到旁路由 IP；旁路由收包后经容器内 `nftables` `tproxy :7896` 进入 `mihomo` 完成分流与域名嗅探。

### 2. Docker / NAS / 终端显式接入 `:7890`
对于不经过主路由网关的设备、宿主机自身容器或临时终端测试，可在面板 **「网络与 TProxy」** 顶部卡片确认混合代理已开启后直接使用：

```bash
export http_proxy=http://<旁路由IP>:7890 \
       https_proxy=http://<旁路由IP>:7890 \
       all_proxy=socks5://<旁路由IP>:7890
```

如果启用了可选鉴权用户名与密码，代理地址会自动格式化为 `http://user:pass@<旁路由IP>:7890`。

---

## AI Agent MCP 接入

服务端随 Web 面板一并运行，无需额外进程或端口：

- **Endpoint**：`http://<宿主机IP>:7777/mcp`（隔离模式为 `:17777/mcp`）
- **协议**：MCP Streamable HTTP (`2025-03-26`)
- **客户端配置示例**：

```json
{
  "mcpServers": {
    "mihomo-gw": {
      "url": "http://<宿主机IP>:7777/mcp"
    }
  }
}
```

若设置了 `MCP_TOKEN` 环境变量，则需补充请求头 `"Authorization": "Bearer YOUR_MCP_TOKEN"`。

<details>
<summary>查看内置的 12 个 MCP 工具列表（点击展开）</summary>

1. `gw_status` — 获取运行状态、内存、连接数、TProxy 与 7890 状态摘要
2. `gw_diag_dns` — 执行防污染 DNS 诊断测试
3. `gw_diag_targets` — 测试关键海外目标与镜像站 TTFB
4. `gw_diag_ports` — 检查 5 个核心端口及转发状态
5. `gw_logs` — 读取近期容器与内核日志
6. `gw_proxy_groups` — 读取策略组与当前选中节点
7. `gw_proxy_switch` — 切换指定策略组节点
8. `gw_subscriptions_list` — 列出订阅摘要（严格脱敏 URL）
9. `gw_rules_list` — 查看当前规则模板与置顶自定义规则
10. `gw_rule_upsert` — 新增或调整置顶自定义规则
11. `gw_host_upsert` — 新增或更新静态 Hosts 映射
12. `gw_compile_reload` — 全量重编 `config.yaml`、`mihomo -t` 校验并热重载

</details>

---

## GitHub Actions 自动构建

仓库已内置 [`.github/workflows/docker-publish.yml`](.github/workflows/docker-publish.yml)：

- **触发时机**：
  - 推送到 `main` 分支（自动打上 `:main`、`:sha-<short>` 与 `:latest` 标签）
  - 推送 `v*` 版本 Tag（自动按 SemVer 打标）
  - Pull Request 到 `main` 分支（仅运行测试与试构建，不推送镜像）
  - Actions 页面手动触发 `workflow_dispatch`（适合随时跟进上游最新 `mihomo` / Zashboard / GeoData）
- **流水线内容**：`go test -v ./...` → 前端 DOM ID 与 `node --check` 静态检查 → 拉取最新离线资源 → 交叉编译 `build/mihomo-gw` → Docker Buildx 构建并推送至 `ghcr.io/hakuzero4/mihomo-gw`。

---

## 目录结构

```text
.
├── .github/workflows/
│   └── docker-publish.yml      # GitHub Actions 自动测试、编译并推送 GHCR 镜像
├── cmd/mihomo-gw/
│   └── main.go                 # 服务入口、/data 初始化与生命周期管理
├── docs/screenshots/           # README 展示截图
├── internal/
│   ├── config/                 # 面板状态持久化、YAML 编译器、goja 覆写与快照
│   ├── core/                   # mihomo 进程托管、指标采集与冷启动 geodata 初始化
│   ├── diag/                   # DNS 防污染、目标 TTFB 与端口健康诊断
│   ├── mcp/                    # Streamable HTTP MCP 服务端与脱敏工具集
│   ├── server/                 # Web 面板 HTTP API 与静态资源托管
│   ├── tproxy/                 # nftables 与策略路由自动化管理
│   └── updater/                # mihomo 核心 / Zashboard / GeoData 在线更新与回滚
├── panel/
│   ├── index.html              # 定制运维面板单页应用
│   └── vendor/codemirror/      # 离线打包的 CodeMirror 5 及 YAML/JS 高亮依赖
├── scripts/
│   └── prepare-assets.sh       # 构建前自动拉取离线资产脚本
├── Dockerfile
├── docker-compose.prod.yml
└── docker-compose.test.yml
```

## 致谢

- [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)
- [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)
- [Zephyruso/zashboard](https://github.com/Zephyruso/zashboard)
- [CodeMirror 5](https://codemirror.net/5/)
