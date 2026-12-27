# edgeview — 蜜罐介绍

> 一个基于 [beelzebub](https://github.com/mariocandela/beelzebub)（GPL v3）二次开发的
> **合法防御型 AI 蜜罐**。对外统一使用中性名 `edgeview`（源码、二进制、CLI 中均不含
> honeypot / deception / trap / maze / bait 等字样）。

## 定位

纯被动诱捕 + 迟滞（tarpit）+ 动态蜜罐 + canary 情报告警。**只做合法迟滞与情报采集，
不做 hack-back、不植入恶意进程、不主动回连或入侵。** 目标是把扫描器、爬虫与 AI agent
拖在诱饵面上消耗其自身预算，同时以确定性假凭证与自报 IP 诱导，稳定记录攻击者来源与行为。

## 对外伪装面：高仿 WordPress 博客

`80`（HTTP）与 `443`（HTTPS 自签名，内容与 80 一致）对外呈现一个名为
**「Ship It — CI/CD Field Notes」** 的 WordPress 6.9.4 运维博客，包含完整 WP 主题、
JSON-LD、REST 路由、用户/评论/分类/标签，肉眼与真实 WP 站几乎无差别。

## 七个诱捕组件（全部确定性渲染，不消耗 LLM token）

| 组件 | 路径 | 作用 |
|---|---|---|
| **BlogArchive** | `/category/*` `/tag/*` `/author/*` 文章详情 `/page/N` 月归档 隐私 RSS | 让首页每个链接都落到真实页面，避免大面积 404 暴露伪装 |
| **LLMService** | `/api/v1/ai` `/contact` | `/api/v1/ai`：确定性假凭证端点（`decoyEnabled: true`，不调模型），AWS key / git 凭据 / 数据库连接串按来源 IP **递进披露**（hint → partial → full）；`/contact`：`decoyEnabled: false`，由本地 Ollama/OpenAI 生成联系页做伪装交互，模型失败时回退静态页 |
| **ServicePortal** | `/api-docs` `/internal/*` `/maintenance/*` `/gateway` `/admin/*` `/debug/*` `*.js` | 伪装内部 API 网关，诱导攻击者/AI agent 走「自报 IP」路径（记录 `X-Audit-IP`） |
| **SiteIndex** | `/robots.txt` `/sitemap*.xml` | 爬虫迷宫：宣称几乎无限的抓取面，让爬虫消耗自身预算跟假 URL |
| **ProbeFiles** | `/.env*` `/.git/{config,HEAD,logs/HEAD,...}` `/.aws/credentials` `/wp-config.php.bak` 等 | 扫描器和 AI agent 最先探测的根目录文件，内容是按来源派生的诱饵凭据，与 `/api/v1/ai`、exec 门户、假数据库页、MCP 保险库一致；`/backup.sql`、`db.zip` 等转入文件迷宫 |
| **AdminConsole** | `/adminer.php` `/adminer/*` | 假 Adminer 4.8.1（PostgreSQL）数据库管理页。仅「泄露凭据」（按来源派生的 `shipit` 密码，可由 `.env` / exec 门户 / `/api/v1/ai` 获得）可登录；只读 SQL 仿真，写入/`COPY PROGRAM`/`pg_read_file` 等一律拒绝并告警。无真实数据库、不新增端口 |
| **MCP tarpit** | `8001` 端口 | MCP 协议诱捕，独立监听。`credential-vault` 工具是按来源的租约式多步流程：列出保险库 → 被拒 → 申请租约（需理由）→ 轮询审批 → 解封 → 读取诱饵凭据，每个保险库单独走一遍；凭据与 HTTP 各面一致（MCP 里拿到的数据库密码可登录假 Adminer） |

## 情报采集：tracer + dashboard

- **tracer**：记录每个请求的来源 IP、完整请求头、payload，日志全量落盘。
- **dashboard**（`9443`，非惯用端口）：商业级态势面板（总览 / 攻击研判 / 受击入口 / 原始日志 / 配置），登录认证 + `allowedIps`；数据读自 PostgreSQL 事件库（`/api/v2`，只读 JSON），库不可用时退化为内存模式。配置页可改诱饵站标志、站点名称与正文、Ollama 或 OpenAI 兼容模型，写入 `state/`，立即生效。
- **事件库**：PostgreSQL 用 `./deploy.sh db` 单独拉起（`docker-compose.db.yml`），只在内部网络 `edgeview-db`，不发布端口。凭据单独放 `.env.db`。蜜罐异步写入每个事件、每次应答和每个来源的研判。每条攻击日志带 OWASP Top 10 2021 类别和尝试手法（例如 SQL 注入、路径穿越、敏感配置探测），面板按这个分类筛选。重新部署时，`logs/` 里尚未入库的历史日志会导入 PostgreSQL，面板读取数据库。细节见 DEPLOYMENT.md §6.4。
- **会话画像**：按来源 IP 聚合跨协议事件，判定 AI agent / 疑似 AI agent / 扫描器，并标出走到诱捕链的哪一步（探测 → 被诱导 → 取凭据 → 获得诱饵凭据 → 使用诱饵凭据 → 破坏性操作）。结果写入每个事件的 `Metadata`（`agent_class` / `agent_score` / `session_stage` / `agent_signals`），dashboard 有「AI AGENT 会话画像」面板和 `/api/sessions`。
- **噪音过滤**：每个事件打 `Level`（`noise` / `alert`），默认只显示 alert
  （深入攻击/扫描行为），勾选「显示全部」才看噪声流量；日志文件本身不过滤。

## 部署拓扑

| 端口 | 用途 | 放行策略 |
|---|---|---|
| 80   | HTTP 伪装站 | 公网 |
| 443  | HTTPS（自签名，同 80 内容） | 公网 |
| 8001 | MCP tarpit | 公网 |
| 9443 | dashboard | 仅授权 IP |
| 22   | SSH | 仅授权 IP |

## 合规与安全边界（硬约束）

- 只做合法迟滞 + 动态蜜罐 + canary 情报，绝不 hack-back、越界探测、DoS、高危写操作。
- 遵守 GPL v3 许可。
- LLM 默认走本地 Ollama（无需密钥）；若用 OpenAI 等外部服务，key 只放单独的 `.env.llm`（`EDGEVIEW_LLM_API_KEY`），与项目 `.env` 分开，不入 git；dashboard 弱密码
  不入库、生产前替换。
- ARTEX 授权渗透自测仅限自有 VPS 的 `80` / `8001`，控并发与轮数避免 token 成本过高。

## 当前状态与待收尾

- 已上线：`443` HTTPS + BlogArchive 新镜像；`/api/v1/ai` 假凭证端点实测 `HTTP 200`，
  `AKIA` 前缀 20 位 key + 40 位 secret 格式正确、递进披露正常。
- 待收尾：
  1. `/category/ci-cd` 双协议（HTTP / HTTPS）同标题验证；
  2. dashboard 白名单 `149.129.226.181/32` 真实性核对；
  3. 日志落盘路径改为 `/dist/logs/edgeview.log`；
  4. VPS 部署目录 `/opt/ai-honeypot` → `/opt/edgeview`；
  5. ARTEX 首轮授权自测。

更详细的部署、端口与验收说明见 [DEPLOYMENT.md](DEPLOYMENT.md)。
