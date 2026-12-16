# relay-legado

[![CI](https://github.com/jackma15115/relay-legado/actions/workflows/ci.yml/badge.svg)](https://github.com/jackma15115/relay-legado/actions/workflows/ci.yml)
[![Release & Docker](https://github.com/jackma15115/relay-legado/actions/workflows/release.yml/badge.svg)](https://github.com/jackma15115/relay-legado/actions/workflows/release.yml)
[![Go Version](https://img.shields.io/github/go-mod/go-version/jackma15115/relay-legado)](https://github.com/jackma15115/relay-legado/blob/main/go.mod)
[![Latest Release](https://img.shields.io/github/v/release/jackma15115/relay-legado?include_prereleases)](https://github.com/jackma15115/relay-legado/releases)

一个**零硬编码、完全通用**的 Go 语言 Legado 书源托管与中继服务端（纯 Go，零 CGO，单文件静态二进制）。

它在服务端直接运行任意标准 Legado 书源（CSS / XPath / JSONPath / Regex / `@js:` / `jsLib` / `mainJs` / `Packages.javax.crypto` AES-GCM·CBC·ECB·DES / `data:` Hex 伪协议 / GBK·Big5 编码 / `startBrowserAwait` 交互式子菜单），集中托管每个书源的登录会话、Cookie、限流与缓存，并向下游客户端统一暴露：

1. **极简标准化 JSON API**（`/api/v1/*`）
2. **自动生成的零 JS 薄书源 JSON**（`/api/v1/legado-source`），可直接导入静态 Web 阅读器或 Android Legado 客户端。

---

## 目录

- [架构概览](#架构概览)
- [目录结构](#目录结构)
- [快速开始](#快速开始)
  - [方式一：下载预编译 Release 二进制](#方式一下载预编译-release-二进制)
  - [方式二：Docker 直接拉取多架构镜像（推荐）](#方式二docker-直接拉取多架构镜像推荐)
  - [方式三：Docker Compose 部署](#方式三docker-compose-部署)
  - [方式四：从源码编译或 `go install`](#方式四从源码编译或-go-install)
- [环境变量说明](#环境变量说明)
- [公开 API 参考](#公开-api-参考)
- [下游客户端接入](#下游客户端接入)
- [安全模型与数据目录](#安全模型与数据目录)
- [开发、构建与发布](#开发构建与发布)

---

## 架构概览

```text
+--------------------------+        +--------------------------------------------+        +---------------------+
|  下游阅读客户端           |        |             relay-legado (Go)              |        |  任意上游书源站点    |
|  - 静态 Web 阅读器        |  JSON  |  /api/v1/*  (CORS + Client API Key + LRU)  |  HTTP  |  - HTML (UTF-8/GBK) |
|  - Android Legado        +------->+  runner     (每源串行锁 + 限流 + 超时中断)  +------->+  - 加密 JSON API    |
|  - 任意自定义客户端       |        |  legado     (Goja JS 沙箱 + 规则引擎)      |  SSRF  |  - 登录态 Cookie 站 |
|                          |        |  store      (JSON 持久化 + 上下文补水表)    |  Guard |  - 纯 JS mainJs 源  |
+--------------------------+        +--------------------------------------------+        +---------------------+
                                                        ^
                                                        | 同源 Cookie + CSRF 防护 (无 CORS)
                                            +-----------+-----------+
                                            |   /admin 管理面板      |
                                            |   导入/登录/子菜单/联调|
                                            +-----------------------+
```

**核心特性：**

- **完整通用 Legado 引擎**：内置 `goja` ES5/ES6 沙箱、`goquery` (CSS/Jsoup)、`htmlquery` (XPath 1.0)、`ojg` (JSONPath)、`golang.org/x/text` (GBK/GB18030/Big5)，支持 `jsLib`、`loginCheckJs`、`book/chapter.variable`、`java.deviceID()`、`data:...;base64,...,{"type":"..."}` 十六进制载荷、纯 JS `mainJs` 书源，以及 `CryptoJS` / `java.createSymmetricCrypto` / `Packages.javax.crypto.Cipher`（AES-GCM/CBC/ECB、DES）。
- **交互式 `startBrowserAwait` 子菜单支持**：管理面板内置零同源权限的安全沙箱 `<iframe>` 桥接器，支持复杂书源的 `data:text/html` 交互设置页与外链登录页，完成选择后通过 `postMessage` 自动回传最终 DOM 给书源脚本并持久化配置。
- **服务端集中托管状态**：每个书源的 CookieJar、`loginHeader`、`userInfo`、`cache` 独立落盘至 `source-state/<id>.json`，重启不丢失，多设备共享同一套登录态。
- **零 JS 薄书源订阅**：`/api/v1/legado-source` 自动为已启用书源生成零 JS 纯 JSONPath 薄书源（支持单源与全源并发聚合），下游客户端无需执行任何复杂上游脚本或处理跨域。
- **安全与稳定**：出站默认拦截私网/回环/保留段 IP（DNS 绑定 + 逐跳重定向复检 + 响应体上限）；JS 死循环在 `RELAY_EXEC_TIMEOUT_MS` 内强制 `vm.Interrupt` 中断；管理后台强制同源 CSRF 防护且永不输出跨站 CORS 头。

---

## 目录结构

```text
relay-legado/
├── .github/
│   └── workflows/
│       ├── ci.yml               # PR/Push 自动执行 gofmt、go vet、go test -race 与多架构 Docker 验证
│       └── release.yml          # Tag/手动触发编译 9 种全平台二进制 Release 与 amd64/arm64 GHCR 镜像
├── cmd/
│   └── relay/
│       └── main.go              # 进程入口、HTTP 服务与优雅关闭（SIGINT/SIGTERM）
├── internal/
│   ├── config/                  # 环境变量加载、config.json 热更新持久化、RE2 CORS 匹配器 (+ 单测)
│   ├── netx/                    # 出站 HTTP 客户端（SSRF 拦截、DNS 绑定、重定向复检、gzip/deflate）(+ 单测)
│   ├── legado/                  # Legado 规则/URL/加密/Goja 沙箱/执行器/零 JS 薄书源生成器
│   ├── store/                   # 书源与每源状态原子落盘、LRU 缓存、上下文补水表、统计事件
│   ├── runner/                  # 单源串行调度、每源限流、超时控制与状态增量回写
│   ├── admin/                   # /admin/* 与 /admin/api/* 路由、HMAC 会话、交互式子菜单桥接与 embed 页面
│   └── api/                     # /healthz 与 /api/v1/* 公开中继路由、CORS 与 Client API Key 鉴权
├── tests/
│   └── e2e_test.go              # 全链路黑盒集成与安全测试套件
├── deploy/
│   ├── Dockerfile               # BuildKit 跨架构零 CGO 静态镜像（linux/amd64、linux/arm64）
│   └── docker-compose.yml       # 开箱即用的 Docker Compose 编排文件
├── Makefile                     # 本地构建、交叉编译、测试、检查与镜像快捷命令
├── .env.example                 # 全量环境变量模板与注释
├── go.mod
├── go.sum
└── README.md
```

---

## 快速开始

### 方式一：下载预编译 Release 二进制

前往 [Releases 页面](https://github.com/jackma15115/relay-legado/releases) 下载对应平台的压缩包（均附带 `checksums.txt` SHA-256 校验值）：

| 操作系统 | 架构 | 文件名模式 | 典型适用设备 |
| --- | --- | --- | --- |
| **Linux** | x64 (`amd64`) | `relay-legado_<ver>_linux_amd64.tar.gz` | 常规 x86_64 服务器 / VPS / 桌面 |
| **Linux** | x86 (`386`) | `relay-legado_<ver>_linux_386.tar.gz` | 32 位 x86 主机 |
| **Linux** | ARM64 (`arm64`) | `relay-legado_<ver>_linux_arm64.tar.gz` | Oracle ARM / AWS Graviton / 树莓派 4/5 / ARM64 NAS |
| **Linux** | ARMv7 (`armv7`) | `relay-legado_<ver>_linux_armv7.tar.gz` | 32 位 ARM 树莓派 / OpenWrt / 路由器 / NAS |
| **Windows** | x64 (`amd64`) | `relay-legado_<ver>_windows_amd64.zip` | 64 位 Windows |
| **Windows** | x86 (`386`) | `relay-legado_<ver>_windows_386.zip` | 32 位 Windows |
| **Windows** | ARM64 (`arm64`) | `relay-legado_<ver>_windows_arm64.zip` | ARM64 Windows 设备 |
| **macOS** | Intel (`amd64`) | `relay-legado_<ver>_darwin_amd64.tar.gz` | Intel Mac |
| **macOS** | Apple Silicon (`arm64`) | `relay-legado_<ver>_darwin_arm64.tar.gz` | M1 / M2 / M3 / M4 Mac |

解压后启动示例（Linux / macOS）：

```bash
export RELAY_ADMIN_TOKEN="<your-strong-admin-token>"
export RELAY_CORS_ORIGINS="https://your-reader.pages.dev"
./relay-legado
```

Windows PowerShell 启动示例：

```powershell
$env:RELAY_ADMIN_TOKEN = "<your-strong-admin-token>"
$env:RELAY_CORS_ORIGINS = "https://your-reader.pages.dev"
.\relay-legado.exe
```

启动后访问 `http://127.0.0.1:8787/admin/` 登录管理面板即可导入书源、配置登录态并运行联调。

### 方式二：Docker 直接拉取多架构镜像（推荐）

镜像托管于 GitHub Container Registry（GHCR），原生提供 `linux/amd64` 与 `linux/arm64` 双架构：

```bash
docker run -d --name relay-legado \
  --restart unless-stopped \
  -p 8787:8787 \
  -v "$(pwd)/relay-data:/data" \
  -e RELAY_ADMIN_TOKEN="<your-strong-admin-token>" \
  -e RELAY_PUBLIC_URL="https://relay.example.com" \
  -e RELAY_CORS_ORIGINS="https://your-reader.pages.dev" \
  ghcr.io/jackma15115/relay-legado:latest
```

可用镜像标签：
- `ghcr.io/jackma15115/relay-legado:latest`（最新稳定 Release 或 `main` 分支）
- `ghcr.io/jackma15115/relay-legado:vX.Y.Z` / `:X.Y` / `:X`（语义化版本固定标签）
- `ghcr.io/jackma15115/relay-legado:main`（`main` 分支最新构建）

### 方式三：Docker Compose 部署

```bash
git clone https://github.com/jackma15115/relay-legado.git
cd relay-legado
cp .env.example .env
# 编辑 .env，至少设置 RELAY_ADMIN_TOKEN、RELAY_PUBLIC_URL 与 RELAY_CORS_ORIGINS

docker compose -f deploy/docker-compose.yml up -d
```

### 方式四：从源码编译或 `go install`

要求 Go 1.24+：

```bash
# 直接安装到 $GOPATH/bin
go install github.com/jackma15115/relay-legado/cmd/relay@latest

# 或克隆仓库本地编译静态二进制
git clone https://github.com/jackma15115/relay-legado.git
cd relay-legado
make build
```

---

## 环境变量说明

完整模板见 [.env.example](.env.example)。

### 基础与安全（进程级，启动时生效）

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `LISTEN_ADDR` | `:8787` | HTTP 监听地址 |
| `RELAY_DATA_DIR` | `./relay-data` | 持久化数据目录（配置、书源与各源登录态） |
| `RELAY_PUBLIC_URL` | `""` | 对外根地址（如 `https://relay.example.com`），用于薄书源生成完整 URL；留空则按请求 `Host` 与 `X-Forwarded-Proto` 推断 |
| `RELAY_ADMIN_TOKEN` | `""` | 管理面板 `/admin` 登录口令（兼容 `RELAY_ADMIN_KEY`）；**未设置时管理面板默认锁定** |
| `RELAY_EXEC_TIMEOUT_MS` | `45000` | 单次书源任务最大执行超时（ms，含 Goja JS 强制中断） |
| `RELAY_HTTP_TIMEOUT_MS` | `25000` | 单次上游 HTTP 请求超时（ms） |
| `RELAY_MAX_UPSTREAM_BYTES` | `16777216` | 单次上游响应体最大允许字节数（默认 16 MiB） |
| `RELAY_ALLOW_PRIVATE_NETS` | `false` | 是否允许出站请求私网/回环 IP（生产环境保持 `false`） |
| `RELAY_ALLOWED_PRIVATE_HOSTS` | `""` | 允许访问的特定私网主机名/IP 白名单（逗号分隔） |

### 运行时设置（初值由环境变量提供，可在 `/admin` 热改并落盘 `config.json`）

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `RELAY_CLIENT_AUTH_REQUIRED` | `false` | 是否强制 `/api/v1/*` 校验客户端 API Key |
| `RELAY_CLIENT_API_KEY` | `""` | 下游客户端访问口令 |
| `RELAY_CORS_ORIGINS` | `""` | 允许跨站访问 `/api/v1/*` 的前端源，支持 `*`、精确域名、通配符 `https://*.pages.dev`、RE2 正则 `/pattern/` 或 `re:pattern` |
| `RELAY_DEVICE_ID` | `""` | 默认 `java.deviceID()`；留空时首次启动自动生成 16 位十六进制 Android ID 并持久化 |
| `RELAY_DEFAULT_INTERVAL_MS` | `500` | 默认单书源请求最小间隔（ms） |
| `RELAY_CACHE_TTL_EXPLORE_KINDS` | `3600` | 发现分类缓存时长（秒，0 为关闭） |
| `RELAY_CACHE_TTL_SEARCH` | `600` | 搜索结果缓存时长（秒） |
| `RELAY_CACHE_TTL_EXPLORE` | `600` | 发现列表缓存时长（秒） |
| `RELAY_CACHE_TTL_BOOK` | `3600` | 书籍详情缓存时长（秒） |
| `RELAY_CACHE_TTL_TOC` | `1800` | 目录列表缓存时长（秒） |
| `RELAY_CACHE_TTL_CONTENT` | `21600` | 章节正文缓存时长（秒） |

---

## 公开 API 参考

当开启 `RELAY_CLIENT_AUTH_REQUIRED=true` 时，以下 `/api/v1/*` 接口支持任一方式携带口令：

- `Authorization: Bearer <ClientAPIKey>`
- `X-API-Key: <ClientAPIKey>` 或 `X-Relay-Key: <ClientAPIKey>`
- 查询参数 `?apiKey=<ClientAPIKey>`

| 方法 | 路径 | 参数 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/healthz` | 无 | 健康检查（免鉴权），返回 `{ ok, status, version }` |
| `GET` | `/api/v1/sources` | 无 | 列出所有已启用书源及其搜索/发现能力 |
| `GET` | `/api/v1/explore/kinds` | `source` | 获取指定书源的发现分类列表 |
| `GET` | `/api/v1/search` | `source`（或 `all`）, `q`, `page` | 搜索书籍；`source=all` 并发聚合查询全部已启用书源 |
| `GET` | `/api/v1/explore` | `source`, `url`, `page` | 按发现分类 URL 拉取书单 |
| `GET` | `/api/v1/book` | `source`, `ref` 或 `url` | 获取书籍详情（自动补水服务端 `BookContext` 与变量） |
| `GET` | `/api/v1/toc` | `source`, `ref` 或 `url` | 获取章节目录，返回可直接访问的 `contentApiUrl` |
| `GET` | `/api/v1/content` | `source`, `ref`, `bookRef`, `url` | 获取格式化后的章节正文 |
| `GET` | `/api/v1/asset` | `source`, `url` | 带源 Cookie / Referer 代理封面图片（仅允许 `image/*`） |
| `GET` | `/api/v1/legado-source` | `source`, `aggregate`, `aggregateOnly`, `proxyCover`, `includeKey` | 导出标准零 JS Legado 薄书源 JSON 数组 |

---

## 下游客户端接入

### 1. 静态 Web 阅读器（构建期预设）

在阅读器主项目的 `site.config.json` 中配置 `relay` 字段，构建后的静态站点打开即自动同步薄书源：

```json
{
  "relay": {
    "url": "https://relay.example.com",
    "apiKey": "",
    "autoSync": true,
    "proxyCover": false
  }
}
```

### 2. 静态 Web 阅读器（开放手动模式）

在阅读器「书源管理 → 导入书源 → 从 Relay」填入 Relay 地址（及可选 API Key）即可一键导入。

### 3. Android Legado 客户端

在 Legado 中进入「我的 → 书源管理 → 网络导入」，粘贴：

- 逐源薄书源：`https://relay.example.com/api/v1/legado-source`
- 含全源聚合：`https://relay.example.com/api/v1/legado-source?aggregate=1`
- 若启用了客户端 API Key，可在查询串追加 `&apiKey=<KEY>&includeKey=1`。

---

## 安全模型与数据目录

### 数据目录（`RELAY_DATA_DIR`，默认 `./relay-data`）

所有持久化文件均使用临时文件 + `fsync` + 原子重命名写入，文件权限 `0600`：

```text
relay-data/
├── config.json              # 运行时热改配置（设备 ID、CORS、限流、TTL、客户端 Key）
├── sources.json             # 托管书源列表及单源元数据
└── source-state/
    └── <sourceId>.json      # 按书源隔离的持久化 CookieJar 与 KV 状态
```

### 安全边界

- **管理面与数据面隔离**：`/admin/*` 永不输出跨站 CORS 响应头，依赖 `HttpOnly + SameSite=Lax` HMAC Cookie，所有写操作强制同源 `Origin/Referer` 校验；交互式子菜单运行在无 `allow-same-origin` 的隔离沙箱 `<iframe>` 中。
- **SSRF 防护**：默认拦截所有私网、回环、链路本地、保留段 IP（含 IPv4-mapped IPv6），解析后通过 `DialContext` 绑定目标 IP 防 DNS Rebinding，重定向逐跳复检并剥离跨源敏感头。
- **JS 沙箱隔离**：每次执行运行在全新 Goja Runtime 中，不暴露宿主机文件系统/OS 接口，超时由独立 watchdog 触发 `vm.Interrupt` 强杀。

---

## 开发、构建与发布

```bash
# 运行全部单元测试与黑盒集成测试（带竞态检测）
make test

# 静态检查与格式检查
make vet
make fmt

# 本地交叉编译静态二进制
make build-linux
make build-linux-arm64
make build-windows
make build-darwin-arm64

# 本地构建 Docker 镜像
make docker
```

### 触发自动发布（GitHub Actions）

推送语义化版本标签（`v*`）即可自动执行测试、编译全平台 9 种二进制压缩包 + `checksums.txt` 创建 GitHub Release，并同步推送 `linux/amd64` + `linux/arm64` 多架构 Docker 镜像至 GHCR：

```bash
git tag v0.1.0
git push origin v0.1.0
```
