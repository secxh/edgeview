# Edgeview 部署文档

> 面向运维/安全人员的一次完整部署手册：从代码准备、本地验证、Docker 端到端冒烟，到 VPS 加固上线、DNS 解析与部署后验收。
>
> 本文件描述 **edgeview**（网络服务模拟与流量观测框架）的部署流程。所有监听服务仅用于在**获得授权、且已隔离**的环境中模拟服务并观测入站交互，不实施主动回连、不植入恶意程序、不主动入侵。

---

## 目录

1. [部署前须知](#1-部署前须知)
2. [架构与端口清单](#2-架构与端口清单)
3. [前置条件](#3-前置条件)
4. [配置文件说明](#4-配置文件说明)
5. [本地构建与验证](#5-本地构建与验证)
6. [方式 A：Docker Compose 部署（推荐）](#6-方式-adocker-compose-部署推荐)
7. [方式 B：Go 二进制 + systemd](#7-方式-bgo-二进制--systemd)
8. [VPS 安全加固](#8-vps-安全加固)
9. [DNS 解析](#9-dns-解析)
10. [部署后验收清单](#10-部署后验收清单)
11. [日志与监控](#11-日志与监控)
12. [升级与回滚](#12-升级与回滚)
13. [合规与安全红线](#13-合规与安全红线)

---

## 1. 部署前须知

### 1.1 代码状态检查（当前必须做）

本项目已完成二次开发（改名 + 自定义服务配置），但 **改动尚未提交到 Git，且 `origin` 仍指向原始仓库**：

```bash
git remote -v   # 当前仍为 github.com/beelzebub-labs/beelzebub.git
git status -s    # 大量未提交改动
```

部署到 VPS 前，二选一：

- **推送到你自己的私有仓库**（推荐）：
  ```bash
  git remote rename origin upstream
  git remote add origin <你的私有仓库地址>
  git add -A && git commit -m "edgeview 二次开发"
  git push -u origin main
  ```
- **或打包后人工上传**（旧机器升级也走这条）：
  ```bash
  ./pack.sh
  scp ../edgeview-src-YYYYMMDD.tar.gz root@<VPS_IP>:/opt/edgeview/
  ```
  然后在 `/opt/edgeview` 解压，并执行 `docker compose build`。详见 §12。

> 未推送前，VPS 上 `git clone` 得到的仍是原始项目，不是本二开版本。务必先完成此步。

### 1.2 合法红线

- 只做**授权范围内的被动观测与迟滞**（慢响应、多轮对话、无限目录迷宫）。
- **不**主动回连、**不**植入恶意进程、**不**主动入侵或 hack-back。
- 部署前核对 VPS 服务商 **ToS**（部分厂商禁止架设交互式诱饵/蜜罐类服务）。
- 独立隔离部署，与任何真实业务网络隔离。

---

## 2. 架构与端口清单

单个 edgeview 进程（或单个容器）同时监听多个服务，配置由 YAML 声明。攻击面已收敛到 **80 单域名多路径（HTTP 与 HTTPS 同页面）**，AI 诱捕保留 **MCP 独立端点**（8001）。

| 端口 | 协议 | 配置文件 | 用途 / 描述 |
| --- | --- | --- | --- |
| `80` | HTTP | `http-80.yaml` | 主攻击面（单域名多路径）：WordPress 6.9.4 伪装站「Ship It—CI/CD Field Notes」+ ServicePortal 诱导接口（`/api-docs`、`/internal/*`、`/maintenance/*`、`/gateway`、`/admin/*`、`/debug/*`、`*.js`）+ LLM 动态蜜罐（`/api/v1/ai`、`/contact`）+ 爬虫迟滞（`/robots.txt`、`/sitemap*.xml`）+ BlogArchive 归档页（分类/标签/作者/文章/分页/关于） |
| `443` | HTTPS | `https-443.yaml` | 与 `80` 完全同页面（复制同一套 commands + 自签名 TLS），覆盖尝试 HTTPS 的扫描器/AI |
| `8001` | MCP | `mcp-tarpit-8001.yaml` | AI 诱捕专用 MCP 多轮迟滞服务（credential-vault 工具：按来源的租约式多步流程（list → request_lease → 轮询审批 → 解封 → 读取诱饵凭据）+ `responseDelayMs`），独立端点 |
| `9443`（可配） | HTTP | `core.dashboard` | 命中日志查看面板（默认关闭，非惯用端口 + IP 白名单 + 账号密码） |

**端口开放原则**：只开放需要模拟的端口。`80` 与 `443` 是对外主入口（HTTP/HTTPS 同页面）；`8001` 是 MCP 诱捕端点；其余一律关闭。管理用 SSH（22 或其他端口）与 dashboard 仅对可信来源 IP 开放。

### 2.1 VPS 端口放行清单（安全组 / 防火墙）

部署到 VPS 时，只需放行下面 **3 个 TCP 端口**（与 `docker-compose.yml` 的 `ports` 映射一致），其余一律关闭：

| 端口 | 用途 | 是否必开 |
| --- | --- | --- |
| `80` | WP 伪装站 + ServicePortal 诱导 + LLM 动态蜜罐 + 爬虫迟滞（单域名多路径） | ✅ 主入口，必开 |
| `443` | HTTPS 同页面（自签名 TLS，覆盖 HTTPS 扫描器/AI） | ✅ 主入口，必开 |
| `8001` | MCP 多轮迟滞（AI 诱捕） | 可选（启用 MCP 诱捕时开） |

**Dashboard 端口（可选，启用时开）：**

| 端口 | 用途 | 是否必开 |
| --- | --- | --- |
| `9443`（或自定非惯用端口） | 命中日志查看面板 | 可选；只对授权 IP 放行 |

**无需放行的端口：**

- `2112`（Prometheus metrics）：`core.prometheus.enabled` 默认 `false`，未开启。
- Ollama 的 `11434`：若 80 端口 LLM 诱捕改用本地 Ollama，仅在本机回环调用，**不要对外放行**。
- `22`（SSH）：仅对可信来源 IP 放行，不要 `0.0.0.0/0`。
- 已移除的 `8082` / `8083` / `8888` / `8889`：能力已合并回 80，不再监听。

最小部署（只跑 WP 伪装站 + LLM 蜜罐）时，只需放行 **`80` 与 `443`**。

### 2.2 HTTPS 与博客归档说明

- **HTTPS（443）**：`https-443.yaml` 是 `http-80.yaml` 的完整副本（同一套 commands、同一 WordPress 伪装站），仅 `address` 改为 `:443` 并新增 `tlsCertPath` / `tlsKeyPath`。证书为自签名，位于 `certs/edgeview.crt` 与 `certs/edgeview.key`，由 `docker-compose.yml` 的 `./certs:/certs` 挂载进容器、并发布 `443:443`。HTTP 与 HTTPS 返回完全相同的页面。
  - 更换真实证书：替换 `certs/` 下两个文件，并按需更新 `https-443.yaml` 的路径即可；自签名证书浏览器会提示警告，属预期（与伪装站的占位域名 `example.org` 一致）。
- **博客归档（BlogArchive）**：首页所有内链（分类 `/category/*`、标签 `/tag/*`、作者 `/author/*`、文章详情、分页 `/page/*`、`/about/`）此前因未配置路由而返回 404，现已由 `internal/plugins/blog.go` 的 `BlogArchive` 插件确定性渲染。5 篇首页文章有完整正文；无文章的归档（如 `monitoring`、`terraform`）会确定性生成「更早文章」避免空页。内容全程确定性生成，不调用 LLM，快且零成本。

---

## 3. 前置条件

### 3.1 VPS 规格建议

| 项目 | 最低 | 建议 |
| --- | --- | --- |
| CPU | 1 vCPU | 2 vCPU |
| 内存 | 512 MB | 1–2 GB |
| 磁盘 | 10 GB | 20 GB SSD |
| 系统 | 任意主流 Linux | Ubuntu 22.04 / 24.04 LTS、Debian 12 |

> LLM 动态响应（80 端口的 `/api/v1/ai`、`/contact`）需要访问外部模型 API，额外需要出站 HTTPS。

### 3.2 依赖

**方式 A（Docker，推荐）**：
- Docker Engine ≥ 20.10
- Docker Compose v2（`docker compose` 子命令可用）

**方式 B（本地二进制）**：
- Go（版本见 `go.mod`，当前 `1.26.0`）
- Git、Make

---

## 4. 配置文件说明

```
configurations/
├── edgeview.yaml        # 核心配置：日志 / RabbitMQ / Prometheus / Cloud
├── plugins.yaml         # 插件声明（编译进运行时的外部插件）
├── lockfile.yaml        # 插件锁文件（由 edgeview plugin 管理，勿手改）
└── services/            # 服务定义目录（每个 YAML 一个监听服务）
    ├── http-80.yaml
    └── mcp-tarpit-8001.yaml
```

### 4.1 核心配置 `edgeview.yaml`

```yaml
core:
  logging:
    debug: false
    logsPath: ./logs
  tracings:
    rabbit-mq:
      enabled: false      # 是否把事件推送到 RabbitMQ
      uri: ""
  prometheus:
    enabled: false        # 是否开启 metrics（默认关闭、不监听端口）
    path: "/metrics"
    port: ":2112"
  edgeview-cloud:
    enabled: false
    uri: ""
    auth-token: ""
  dashboard:            # 命中日志查看面板（默认关闭）
    enabled: false
    address: "127.0.0.1:9443"
    username: "admin"
    password: ""        # 或用 EDGEVIEW_DASHBOARD_PASSWORD 注入
    allowedIps:
      - "127.0.0.1/32"
    maxEvents: 1000
```

### 4.2 `.env`（可选，Compose 读取）

Compose 会读取项目根目录 `.env`。需要时才创建：

```bash
# 仅使用平台上报时设置
EDGEVIEW_CLOUD_ENABLED=false
EDGEVIEW_CLOUD_URI=
EDGEVIEW_CLOUD_AUTH_TOKEN=

# 仅启用 Dashboard 命中日志面板时设置（覆盖 edgeview.yaml）
# EDGEVIEW_DASHBOARD_ENABLED=true
# EDGEVIEW_DASHBOARD_ADDRESS=:9443
# EDGEVIEW_DASHBOARD_USERNAME=admin
# EDGEVIEW_DASHBOARD_PASSWORD=请改成强密码
# EDGEVIEW_DASHBOARD_ALLOWED_IPS=1.2.3.4/32,10.0.0.0/8
# EDGEVIEW_DASHBOARD_MAX_EVENTS=1000

# 仅安装私有插件时设置
EDGEVIEW_GITHUB_TOKEN=
```

> `.env` 可能含令牌，已加入 `.gitignore`，务必 `chmod 600 .env`。
>
> **LLM 密钥不放在 `.env`。** 需要 OpenAI 等外部服务时，写进单独的 `.env.llm`（见 4.4）。默认的本地 Ollama 不需要密钥。

### 4.3 环境变量（可覆盖配置）

| 变量 | 作用 |
| --- | --- |
| `EDGEVIEW_LLM_API_KEY` | LLM 提供方密钥（仅放 `.env.llm`；旧变量 `OPEN_AI_SECRET_KEY` 已失效） |
| `EDGEVIEW_LOGGING_DEBUG` | 开启调试日志 |
| `EDGEVIEW_LOGGING_LOGS_PATH` | 日志文件路径 |
| `EDGEVIEW_RABBITMQ_ENABLED` / `EDGEVIEW_RABBITMQ_URI` | 事件推送到 RabbitMQ |
| `EDGEVIEW_PROMETHEUS_ENABLED` / `EDGEVIEW_PROMETHEUS_PORT` | metrics 开关 |
| `EDGEVIEW_CLOUD_ENABLED` / `EDGEVIEW_CLOUD_URI` / `EDGEVIEW_CLOUD_AUTH_TOKEN` | 平台上报 |
| `EDGEVIEW_DASHBOARD_ENABLED` / `ADDRESS` / `USERNAME` / `PASSWORD` / `ALLOWED_IPS` / `MAX_EVENTS` | 命中日志面板（覆盖 edgeview.yaml） ；重启后事件列表和 AI agent 会话画像从日志重放恢复（需挂载 `./logs`）；「独立 IP」为累计命中蜜罐的来源（不受事件列表条数限制），保存在 `logs/edgeview-ips.json`，点击卡片可复制全部 IP（逗号分隔） |
| `EDGEVIEW_SERVICES_CONFIG` | 直接用 JSON 数组提供服务配置（覆盖服务目录） |
| `EDGEVIEW_GITHUB_TOKEN` | 拉取私有插件仓库 |

### 4.4 AI 对接配置（LLM 动态蜜罐，80 端口 /api/v1/ai、/contact）

**80 / 443** 的 `/api/v1/ai`、`/contact` 路径使用 `LLMService` 插件，其余服务不依赖 LLM。两条路由的分工由路由级 `decoyEnabled` 决定（覆盖 `plugin.decoyEnabled`）：

| 路由 | `decoyEnabled` | 是否调用模型 | 说明 |
| --- | --- | --- | --- |
| `/api/v1/ai` | `true` | ❌ 不调用 | 按来源 IP 的**确定性**假凭证（hint → partial → full），与 `/.env`、Adminer、MCP vault 的凭据一致，保证跨入口诱捕链闭合 |
| `/contact` | `false` | ✅ 调用 | 由 Ollama/OpenAI 生成 WordPress 联系页（伪装交互）；模型不可用、超时（30s）、限流或返回空内容时，回退到 YAML 中的静态联系页（仍返回 200） |

> `/contact` 的模型对话历史与 `/api/v1/ai` 的递进状态相互独立；提示词在 `plugin.prompt` 中，要求模型不得编造任何凭据。`/contact` 的普通访问不再按「蜜罐假凭证」告警，但带攻击载荷的请求仍会告警。不配置模型时 `/api/v1/ai` 不受影响，`/contact` 返回静态页。

支持两种 provider：

| Provider | 说明 | 是否需要密钥 |
| --- | --- | --- |
| `openai` | 调用 `https://api.openai.com/v1/chat/completions` | ✅ 需要 `EDGEVIEW_LLM_API_KEY` |
| `ollama` | 本地模型，免费离线 | ❌ 无需密钥，需装 Ollama |

> **自定义 endpoint（baseURL）**：`plugin.host` 可覆盖上表默认地址，填**完整 URL**（留空则用默认）。例如接 OpenAI 兼容网关 `host: "https://your-gateway/v1/chat/completions"`，或异地 Ollama `host: "http://10.0.0.5:11434/api/chat"`。`http-80.yaml` 里已以 `host: ""` 占位并附注释。

**配置方式（三选一）：**

1. **独立的 `.env.llm`（推荐）**：密钥写进专用文件 `.env.llm`，与项目 `.env` 分开；Compose 把它作为单独的 `env_file` 加载，不进 Git、不进镜像。
   ```bash
   cp .env.llm.example .env.llm && chmod 600 .env.llm
   # 编辑 .env.llm 填入 EDGEVIEW_LLM_API_KEY
   docker compose up -d --build
   ```

2. **改 YAML 内联**：把 `http-80.yaml` 的 `plugin.openAISecretKey` 换成真实 key（⚠️ 会进版本库，不推荐）。

3. **改用 Ollama**（免费离线，无需 key）：
   ```bash
   # VPS 上安装并启动 Ollama，拉取模型
   curl -fsSL https://ollama.com/install.sh | sh
   ollama pull llama3.1
   # 修改 http-80.yaml：
   #   plugin.llmProvider: "ollama"
   #   plugin.llmModel: "llama3.1"
   #   （删除 openAISecretKey 行）
   # Ollama 在本机默认 endpoint 无需改 host；若部署在别处，追加：
   #   plugin.host: "http://<ollama-host>:11434/api/chat"
   ```

> 不配置任何密钥/模型时，`/contact` 会回退到静态联系页（日志出现一条 plugin failed 警告），`/api/v1/ai` 与 WP 伪装站、MCP 均不受影响；也可直接删除 `/contact` command 关闭模型交互。

### 4.5 LLM 功能测试

分三层，从「不依赖真实 key」到「端到端联通」：

**① 单元测试（本地，无需真实 key / 网络）**

用 `httpmock` 打桩 OpenAI/Ollama 端点，覆盖 provider 选择、输入/输出校验、自定义 prompt、decoy 指令等：

```bash
go test ./internal/plugins/ -run 'LLM|llm' -v
go test ./internal/protocols/strategies/HTTP/ -run LLM -v
```

**② 配置校验（本地，无需 key）**

校验 `llmProvider` / `llmModel` / `openAISecretKey` / `host` 的合法性：

```bash
go run . validate
# 期望：0 error。llmProvider 非法、llmModel 为空、openai 且 secretKey 为空会在此报 error；
#       secretKey 内联占位符（sk-proj-YOUR_KEY_HERE）只产生 warning，不算 error。
```

**③ 端到端验证（需要真实 key，或本机/异地 Ollama）**

启动后打 80 端口的两个 LLM 诱捕路径：

```bash
curl -si http://localhost/api/v1/ai | head -20
curl -si http://localhost/contact   | head -20
```

判定标准：

| 状态 | 返回 | 说明 |
| --- | --- | --- |
| 未配 key / 假 key / 网关不可达 | `500`，日志打印 `openAIKey is empty` / `no choices` / 连接错误 | LLM 未联通（plugin error 统一转 500） |
| 配了真实 key 或 Ollama 可用 | `200`，正文为模型生成的动态诱饵 | LLM 已联通 ✅ |

> 快速判联通：`docker compose logs -f edgeview` 观察请求 `/api/v1/ai` 时是否打印 `requestJSON`（`log.Debug`）及模型返回，而不是 `openAIKey is empty`。

---

## 5. 本地构建与验证

部署前先在本地跑通全部校验：

```bash
cd /path/to/edgeview

# 1. 依赖与插件声明检查
go mod download
go run . plugin install --no-build

# 2. 构建
make build          # 或 go build -o edgeview .

# 3. 静态检查 + 单元测试
go vet ./...
go test ./...

# 4. 配置校验（schema + 运行时校验）
make validate-all   # 或 go run ./cmd/validate-specs && go run . validate
```

全部通过（无 error）后再继续。

---

## 6. 方式 A：Docker Compose 部署（推荐）

### 6.1 获取代码到 VPS

本机打包，再把压缩包拷到服务器的部署目录：

```bash
./pack.sh
scp ../edgeview-src-YYYYMMDD.tar.gz root@<VPS_IP>:/opt/edgeview/
```

服务器上：

```bash
cd /opt/edgeview
tar xzf edgeview-src-YYYYMMDD.tar.gz
docker compose build
./deploy.sh --no-build
```

压缩包不含 `.env`、`.env.llm`、`.env.db`、`logs/`、`state/`，解压不会删掉这些文件。`docker compose build` 只生成新镜像，随后用 `./deploy.sh --no-build` 启动数据库和蜜罐。

也可以从仓库 clone：

```bash
cd /opt
git clone <你的私有仓库地址> edgeview && cd edgeview
```

### 6.2 构建镜像并启动

> **重要**：在 VPS 上请直接用 `docker compose up`，**不要**使用 `./install.sh --docker`。
> `install.sh` 在 Linux 上会检测到可访问宿主网络接口后切换为 `network_mode: host`（用于内网扫描场景），这会让容器直接暴露在宿主机网络命名空间，不利于隔离控制。标准 bridge + 端口映射对 VPS 更可控。

```bash
cd /opt/edgeview

# （可选）如需令牌，先建 .env
# vi .env

# 一键部署：先单独拉起 PostgreSQL（不发布端口），再启动蜜罐。
# 首次运行生成 .env.db。可重复执行，不会覆盖已有密码。
# 只启动数据库：./deploy.sh db
./deploy.sh

# 等价的手动方式（需先有 .env.db，可 cp .env.db.example .env.db 后把 change-me 改成强密码）：
# docker compose build --pull
# docker compose up -d

# 查看状态
docker compose ps
docker compose logs -f edgeview
```

首次构建需拉取 `golang:alpine` 镜像并下载依赖，耗时取决于网络。

### 6.3 Docker 端到端冒烟测试

```bash
# 80：WordPress 伪装站首页
curl -si http://localhost/ | head -20
#   期望：200，Content-Type: text/html，标题 "Ship It — CI/CD Field Notes"

# 80：wp-login 登录页
curl -si http://localhost/wp-login.php | head -5
#   期望：200

# 80：WordPress REST 接口
curl -si http://localhost/wp-json/wp/v2/posts | head -5
#   期望：200，返回 JSON，X-WP-Total: 5

# 80：ServicePortal 诱导接口（外挂在 WP 站上）
curl -si http://localhost/api-docs | head -20
curl -si http://localhost/internal/status | head -20
#   期望：200，Server: nginx/1.18.0

# 80：LLM 动态蜜罐（/api/v1/ai、/contact）
curl -si http://localhost/api/v1/ai | head -20
curl -si http://localhost/contact | head -20
#   期望：200（配置 EDGEVIEW_LLM_API_KEY 后正文为动态诱饵，未配置则生成失败）

# 80：爬虫迟滞（robots.txt / sitemap.xml，SiteIndex 插件）
curl -si http://localhost/robots.txt | head -10
curl -si http://localhost/sitemap.xml | head -10
#   期望：200，Server: Apache/2.4.67 (Debian)，返回大量诱导链接

# 8001：MCP（非 HTTP 语义，用端口监听状态 + 日志验证）
docker compose exec edgeview sh -c 'true' 2>/dev/null || \
  docker port edgeview 8001
#   MCP 端口无法用 curl 直接验证，观察日志确认 "mcp" 服务已启动监听
```

验证 tracer 采集（确认请求头 / 来源 IP 被记录）：

```bash
# 模拟带 X-Audit-IP 自报头的探测
curl -si -H 'X-Audit-IP: 1.2.3.4' http://localhost/api-docs >/dev/null

# 查看日志，应能看到来源 IP 与 X-Audit-IP 双重记录
docker compose logs --tail=50 edgeview | grep -iE 'audit|source|ip'
```

### 6.4 PostgreSQL 事件库（长期分析）

PostgreSQL（`postgres:17-alpine`）由 `docker-compose.db.yml` 单独拉起，不和蜜罐绑在同一个 compose 项目里。`./deploy.sh db` 只启动数据库；`./deploy.sh` 会先启动数据库再启动蜜罐。数据库不发布宿主机端口，只加入 internal 网络 `edgeview-db`。蜜罐把**每个事件、每次应答和每个来源的研判结论**写入其中，并给事件标注 OWASP Top 10 尝试类型。应答记录包含响应字节数、迟滞毫秒、估算 Token、响应开头摘要（最多 4096 字节），以及这次交互里我方模型的结论、供应商、模型名、实测 Token 和耗时。面板点开一条事件，就能看到「攻击方发出 → 我方模型 → 蜜罐返回」和当时返回给对方的内容。SSH / Telnet / TCP 的每条命令各自入库，连接关系留在元数据 `session_id`。面板的「总览 / 攻击研判 / 受击入口 / 原始日志 / 配置」都读这个库。配置页把网站标志、站点正文和模型地址写到 `state/site-profile.json` 与 `state/site-logo`，不改只读的 YAML，因此可以做 7 天、30 天乃至更长的分析，重启和升级都不丢数据。

**安全模型（数据库不会成为新的攻击面）**

| 措施 | 效果 |
| --- | --- |
| 数据库只在 `db` 网络（`internal: true`，子网 `172.28.78.0/24`） | 不发布任何宿主机端口、没有出站、外部无法直连。`./deploy.sh` 启动后把蜜罐的连接地址写成数据库实际分到的内部 IP，不依赖容器主机名解析 |
| 凭据只在 `.env.db`（`deploy.sh` 生成随机密码，权限 600） | 不进 git、不进镜像、不进 `pack.sh` 打包，也不和 `.env` / `.env.llm` 混放 |
| 数据库实例里只有 `edgeview` 一个库、没有其它业务数据（该账号是实例超级用户，这是官方镜像的默认行为） | 即使蜜罐被攻破，库里也只有攻击者自己产生的数据；数据库网络无出站、无发布端口，影响面被限制在 `db` 网络内 |
| 容器 `read_only` + `cap_drop: ALL`（仅保留初始化必需的 5 个能力）+ `no-new-privileges` + 资源限制 | 与蜜罐容器同级别的加固 |
| 写入异步批量、队列有界（2 万条），库不可用时丢弃并计数，**绝不阻塞或拖慢蜜罐应答** | 数据库故障不影响蜜罐对外表现；JSON 日志文件仍是兜底记录 |

> 首次部署请按 §10 验收，并留意 `docker compose -f docker-compose.db.yml logs postgres`。确认 `docker port edgeview-postgres` 没有任何输出。

**行为说明**

- 蜜罐启动时数据库可能还没就绪：会在后台自动重试，就绪后自动恢复。面板不展示数据库连接状态；只有库暂时不可用时才提示。
- 每次启动（包括重新部署）都会把 `logs/edgeview.log` 及轮转文件里数据库还没有的历史事件导入 PostgreSQL，写入是幂等的。面板的总览、研判和原始日志都读这个库。
- 数据库**运行中**宕机期间的事件不会立刻补录进库（仍在日志文件里）；这是为了保证队列有界、绝不影响蜜罐。下次启动时会把日志里缺失的部分补进去。
- 保留期由 `.env.db` 的 `EDGEVIEW_DATABASE_RETENTION_DAYS` 控制（默认 180 天，`0` = 永久），后台每 6 小时清理一次。改完 `docker compose up -d` 生效。
- 没有 `.env.db`（例如用二进制方式部署且没配 `EDGEVIEW_DATABASE_*`）时，蜜罐照常运行，面板退化为「内存模式」：只有最近的事件，重启后靠日志回放恢复，页面顶部会明确提示。
- Token 数是按「4 字节 ≈ 1 Token」从响应字节数**估算**的，用来量化对方模型被迫读了多少内容，不是计费数据。

**备份 / 恢复 / 运维**

```bash
# 备份（在宿主机执行；输出为压缩的自定义格式）
docker exec edgeview-postgres sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > edgeview-$(date +%F).dump

# 恢复到一个空库
cat edgeview-2026-12-25.dump | docker exec -i edgeview-postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists'

# 查看库大小 / 行数
docker exec edgeview-postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "select pg_size_pretty(pg_database_size(current_database()))" -c "select count(*) from events"'

# Prometheus（启用 core.prometheus 后）可观察：edgeview_store_ready / queue_depth / dropped_total / errors_total / written_total
```

数据卷名为 `edgeview-pgdata`。`docker compose down` 不会删除它；`docker compose down -v` 会，请谨慎。外部 BI 工具若要直连，请通过 SSH 隧道或 `docker exec`，不要给 `postgres` 服务发布端口。

### 6.5 持久化日志（可选）

默认 Compose 仅挂载 `./state`。如需把日志文件也持久化到宿主机，编辑 `docker-compose.yml` 的 `volumes` 段：

```yaml
    volumes:
      - "./configurations:/configurations"
      - "./state:/state"
      - "./logs:/logs"      # 新增
```

然后 `docker compose up -d` 重新应用。

---

## 7. 方式 B：Go 二进制 + systemd

适合不想用 Docker 的场景。

### 7.1 构建

```bash
cd /opt/edgeview
go mod download
go run . plugin install --no-build
make build   # 产出 ./edgeview
```

### 7.2 允许绑定特权端口（80）

二选一：

```bash
# 方案 1：setcap（推荐，免 root 运行）
sudo setcap 'cap_net_bind_service=+ep' ./edgeview

# 方案 2：以 root 运行（见下方 systemd）
```

### 7.3 systemd 单元

```bash
sudo tee /etc/systemd/system/edgeview.service >/dev/null <<'EOF'
[Unit]
Description=edgeview emulated network services
After=network.target

[Service]
Type=simple
User=edgeview
Group=edgeview
WorkingDirectory=/opt/edgeview
ExecStart=/opt/edgeview/edgeview run \
  --conf-core /opt/edgeview/configurations/edgeview.yaml \
  --conf-services /opt/edgeview/configurations/services/ \
  --log-level info
Restart=always
RestartSec=3
# 资源限制（可选）
MemoryMax=512M
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

# 建专用用户并授予目录读写（logs / state）
sudo useradd --system --home /opt/edgeview --shell /usr/sbin/nologin edgeview
sudo chown -R edgeview:edgeview /opt/edgeview

# 启动并自启
sudo systemctl daemon-reload
sudo systemctl enable --now edgeview
sudo systemctl status edgeview
```

> 若未用 `setcap` 且以非 root 运行，80 端口绑定会失败；此时可把 `User=root` 或在服务配置里避开特权端口。

日志查看：

```bash
journalctl -u edgeview -f
```

---

## 8. VPS 安全加固

### 8.1 防火墙 / 安全组（只开必要端口）

**云控制台安全组**（入站规则）：

| 端口 | 协议 | 来源 | 用途 |
| --- | --- | --- | --- |
| `22` | TCP | 你的可信 IP（或跳板机） | SSH 管理 |
| `80` | TCP | `0.0.0.0/0` | 主入口（WP + 诱导 + LLM + 迟滞，单域名多路径） |
| `443` | TCP | `0.0.0.0/0` | HTTPS 同页面（自签名 TLS） |
| `8001` | TCP | 按需，`0.0.0.0/0` | MCP 多轮迟滞（AI 诱捕） |
| `9443`（或自定非惯用端口） | TCP | 你的授权 IP | Dashboard 命中日志面板（可选，启用时开） |

出站：允许 HTTPS（LLM / 平台上报），其余最小化。

**主机防火墙（UFW，Docker 场景注意）**：

```bash
# Docker 会绕过部分 UFW 规则，端口开放以云安全组为准；
# 主机层面可额外启用 UFW 兜底
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from <你的IP> to any port 22 proto tcp
sudo ufw allow 80/tcp
sudo ufw allow 8001/tcp
# Dashboard（可选）：只对授权 IP 放行非惯用端口
# sudo ufw allow from <你的IP> to any port 9443 proto tcp
sudo ufw --force enable
sudo ufw status verbose
```

> ⚠️ Docker 与 UFW 交互的坑：`docker compose` 映射端口时会直接改写 iptables，可能绕过 UFW。**务必以云安全组为准**，不要只依赖 UFW。

### 8.2 SSH 硬化

```bash
# 1. 密钥登录（禁用密码）
sudo sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
sudo sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
sudo systemctl reload ssh

# 2. 建议改 SSH 端口（可选）
#    修改 Port 22 后，同步更新安全组
```

### 8.3 其他

```bash
# 系统更新
sudo apt update && sudo apt upgrade -y

# 时区 / 时间同步（影响日志可读性）
sudo timedatectl set-timezone Asia/Shanghai

# 可选：fail2ban 防 SSH 爆破
sudo apt install -y fail2ban
```

### 8.4 独立隔离

- 使用**独立 VPS**，与真实业务、真实数据网络隔离。
- 容器内不挂载宿主机敏感路径；Compose 仅挂载 `configurations`（只读）、`certs`（只读）、`state`、`logs`。不要挂载 `docker.sock`。
- 配置中的凭据一律用**合成凭据**（如 `jordanlee`、`S3cure!P@ssw0rd_2024` 均为诱饵数据），不出现真实密钥。

### 8.5 容器被攻破时的宿主机防护（纵深防御）

蜜罐面向全网，要按「容器迟早可能被攻破」来设计。代码层面没有任何执行外部命令、读取请求指定路径、按请求发起出站连接的功能（模型/平台地址只来自 YAML），所以风险主要来自 Go 标准库/依赖漏洞和配置失误。`docker-compose.yml` 已内置以下限制：

| 措施 | 作用 |
| --- | --- |
| `cap_drop: ALL`（仅保留 `NET_BIND_SERVICE`、`DAC_OVERRIDE`）、`no-new-privileges` | 只有绑定 80/443 和读写挂载目录所需的两个能力，不能提权；容器内进程为 root，但没有特权能力 |
| `read_only: true` + `/tmp` tmpfs（noexec） | 根文件系统只读，攻击者无法落地可执行文件 |
| `configurations`、`certs` 以 `:ro` 挂载 | 失陷进程改不了自己的配置和密钥 |
| 镜像基于 `scratch` | 没有 shell、没有包管理器、没有常用工具 |
| `mem_limit 1g`、`cpus 2`、`pids_limit 512`、`nofile 8192` | 洪泛攻击打不垮宿主机 |
| Docker 日志 20MB×5；应用日志 50MB×4 自动轮转 | 访客无法写满宿主机磁盘 |
| 固定子网 `172.28.77.0/24` | 便于下面的防火墙规则精确匹配 |
| 数据库放在 `internal: true` 的 `db` 网络（`172.28.78.0/24`） | 无出站、不发布端口；该网络本身已隔离，无需额外 iptables |

**还需要在宿主机上做（Compose 做不到）**：容器默认可以主动访问任意地址，包括云厂商元数据服务 `169.254.169.254`（可偷取实例角色凭据）、内网其它机器、宿主机自身的所有监听端口。用 iptables 收紧（需要 root；规则写入后用 `netfilter-persistent save` 持久化）：

```bash
S=172.28.77.0/24

# 1) 容器转发出去的流量（DOCKER-USER 链）：允许对入站连接的回包，阻断元数据与内网
iptables -I DOCKER-USER 1 -s $S -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -I DOCKER-USER 2 -s $S -d 169.254.0.0/16 -j DROP
iptables -I DOCKER-USER 3 -s $S -d 10.0.0.0/8      -j DROP
iptables -I DOCKER-USER 4 -s $S -d 172.16.0.0/12   -j DROP
iptables -I DOCKER-USER 5 -s $S -d 192.168.0.0/16  -j DROP
# 仅用本地 Ollama（不用 OpenAI、不上报云端）时，直接禁止一切主动出站：
# iptables -I DOCKER-USER 6 -s $S -j DROP
# 使用 OpenAI 时保留出站 HTTPS：不加上一行，容器可以访问公网，但不能碰内网/元数据

# 2) 容器访问宿主机自身（INPUT 链）：只放行 Ollama 端口，其余全部拒绝
iptables -I INPUT 1 -s $S -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -I INPUT 2 -s $S -p tcp --dport 11434 -j ACCEPT
iptables -I INPUT 3 -s $S -j DROP
```

> 以上规则未在真实 VPS 上演练过，部署后请用 `docker compose exec` 以外的方式验证（容器内没有 shell）：例如观察 `/contact` 是否仍能拿到模型回复，并在宿主机上 `iptables -L DOCKER-USER -n -v` 确认计数器增长。
>
> **宿主机上的 Ollama**：不要让它监听 `0.0.0.0`。设置 `OLLAMA_HOST=172.28.77.1:11434`（Compose 网桥的宿主侧地址，需先 `docker compose up` 创建网络），并把 `http-80.yaml` 的 `plugin.host` 改成 `http://172.28.77.1:11434/api/chat`。Ollama 本身没有认证，11434 不能暴露公网。

**Dashboard 注意**：它是明文 HTTP，登录密码和事件数据在网络上不加密。只允许固定 IP 访问只能降低风险，建议只在受信网络使用，或放在 TLS 反向代理/SSH 隧道之后；`EDGEVIEW_DASHBOARD_PASSWORD` 用长随机串。登录连续失败 5 次会锁定该来源 10 分钟。

**升级要求**：构建时用 `docker compose build --pull`，并定期重建。Go 标准库的 HTTP/TLS 漏洞是这类面向公网服务的主要风险，运行 `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` 检查。

---

## 9. DNS 解析

将公网域名解析到 VPS IP，使其看起来像正常站点：

```text
# 在域名 DNS 面板添加
A    example.org        <VPS_IP>
A    www.example.org    <VPS_IP>
```

> 服务配置中站点内容里的域名（`example.org`）为占位符，可按需替换为你的真实解析域名，使伪装站更逼真。

解析生效后验证：

```bash
dig +short example.org
curl -si http://example.org/ | head -20
```

---

## 10. 部署后验收清单

- [ ] `docker compose ps`（或 `systemctl status edgeview`）显示运行正常，无 crash-loop
- [ ] `curl http://<IP或域名>/` 返回 WP 首页 200
- [ ] `curl http://<IP或域名>/wp-login.php` 返回登录页 200
- [ ] `curl http://<IP或域名>/api-docs` 命中 ServicePortal 诱导接口
- [ ] `curl http://<IP或域名>/api/v1/ai`（或 `/contact`）命中 LLM 诱捕路径（200）
- [ ] `curl http://<IP或域名>/robots.txt`、`/sitemap.xml` 返回诱导链接（SiteIndex 迟滞）
- [ ] MCP 端点 `8001` 已监听（`docker compose ps` / 日志确认）
- [ ] Dashboard（若启用）可从授权 IP 登录并查看命中日志
- [ ] 日志中能看到来源 IP 与请求头被记录
- [ ] 云安全组只放行了计划内的端口
- [ ] `.env` / `.env.llm`（如有）权限为 600，未提交到 Git，且 LLM 密钥只在 `.env.llm` 中
- [ ] 已核对 VPS 服务商 ToS

---

## 11. 日志与监控

```bash
# Docker 日志
docker compose logs -f edgeview

# systemd 日志
journalctl -u edgeview -f

# 文件日志（若启用 logsPath）
tail -f /opt/edgeview/logs/*.log
```

**可选 Dashboard 命中日志面板**：在 `edgeview.yaml` 设 `core.dashboard.enabled: true`（或用 `EDGEVIEW_DASHBOARD_*` 环境变量覆盖），配好非惯用端口 + 授权 IP + 强密码，并在云安全组只对该授权 IP 放行该端口。浏览器访问即可按「最近 N 条 + 搜索过滤 + 自动刷新」查看命中事件，无需进服务器翻日志：

```yaml
core:
  dashboard:
    enabled: true
    address: ":9443"          # 非惯用端口；如需仅本机访问可改 "127.0.0.1:9443"
    username: "admin"
    password: "改成强密码"      # 或用 EDGEVIEW_DASHBOARD_PASSWORD 注入
    allowedIps:
      - "1.2.3.4/32"           # 你的授权管理 IP（可写多个 / 支持 CIDR）
    maxEvents: 1000
```

> Dashboard 是独立 HTTP 服务，命中数据来自内存环形缓冲（`maxEvents` 条），与文件日志解耦；`./logs` 目录仍会持久化 JSON 文件日志（`docker-compose.yml` 已挂载 `./logs:/dist/logs`）。
>
> 默认只显示「深入攻击/扫描」类事件（诱饵路径命中、非常规 HTTP 方法、敏感路径探测、扫描器 UA、攻击 payload、自报 IP 头、连续 404 扫描）；页面右上角勾选 **all** 可切换到显示全部普通流量（噪声）。文件日志始终全量保留，不受此过滤影响。

**可选 Prometheus**：在 `edgeview.yaml` 设 `core.prometheus.enabled: true`，并放开 `2112` 端口（仅限内网/监控网段，勿对公网开放）：

```yaml
core:
  prometheus:
    enabled: true
    port: ":2112"
```

---

## 12. 升级与回滚

### 12.1 升级（Docker）

本机打包：

```bash
./pack.sh
```

把生成的 `edgeview-src-YYYYMMDD.tar.gz` 拷到服务器的 `/opt/edgeview`，然后：

```bash
cd /opt/edgeview
tar xzf edgeview-src-YYYYMMDD.tar.gz
docker compose build
./deploy.sh --no-build
```

也可以在解压后执行 `./upgrade.sh`，它会按同样顺序构建并启动。

已经在服务器项目目录里、只是重新构建当前这份代码时，仍可直接：

```bash
cd /opt/edgeview
./deploy.sh            # 已有 .env.db 不会被覆盖
docker compose ps
```

数据库结构由程序启动时自动迁移（`schema_migrations` 表，带咨询锁），升级无需手工执行 SQL。从无数据库的旧版本升级时，`deploy.sh` 会新建 `.env.db` 与数据卷，并自动把现有日志补录进库。

### 12.2 回滚

升级前如需保留当前目录，先复制一份：

```bash
cp -a /opt/edgeview /opt/edgeview.bak-$(date +%F)
```

回退时停掉当前容器，把备份目录换回 `/opt/edgeview`，再执行 `./deploy.sh`。数据库卷 `edgeview-pgdata` 会保留。

也可以直接停掉：

```bash
./deploy.sh down
```

### 12.3 停止与卸载

```bash
docker compose down          # 停容器（保留镜像/数据卷）
docker compose down -v       # 连同命名卷一并删除
# systemd 方式
sudo systemctl disable --now edgeview
```

---

## 13. 合规与安全红线

1. **授权**：仅在获得书面授权的环境中部署；严禁指向真实资产。
2. **隔离**：独立主机/网络，不与生产互通。
3. **被动**：只观测、迟滞，不主动回连、不植入、不入侵、不 hack-back。
4. **ToS**：核对 VPS 服务商条款，违反则更换合规厂商。
5. **许可**：遵守项目 GPL v3 许可（见 `LICENSE`）；若二次分发需保留相应义务。
6. **命名**：对外暴露的项目名/二进制/CLI 使用中性名 `edgeview`，不出现诱饵/蜜罐类词汇。
7. **凭据**：配置中只用合成凭据，绝不写入真实密钥、令牌或生产地址。

---

> 部署完成后回到 `README.md` 或 `docs/` 了解服务行为与插件扩展；修改服务定义后先 `make validate-all` 再重启。
