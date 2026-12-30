<div align="center">

# EdgeView · AI 欺骗防御与攻击态势平台

**Passive AI Deception Honeypot, Attacker Profiling & Threat Intelligence Platform**

面向 AI Agent、自动化扫描器与定向渗透的新一代被动式欺骗防御蜜罐系统  
集 **多协议动态诱饵 · AI Agent 行为研判 · 自适应迟滞消耗 · 3D 全球攻击态势大屏 · 标准威胁情报 API** 于一体

[![Go](https://img.shields.io/badge/Go-1.25+-00ADD8?logo=go&logoColor=white)](go.mod)
[![Docker](https://img.shields.io/badge/Docker-Compose%20Ready-2496ED?logo=docker&logoColor=white)](docker-compose.yml)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-180d%20Analytics-4169E1?logo=postgresql&logoColor=white)](docker-compose.db.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPL_v3-6930c3.svg)](LICENSE)
[![Language](https://img.shields.io/badge/Console-中文%20%2F%20English-10b981)](#-产品交付界面预览)

<br />

<img src="docs/assets/overview-zh.gif" alt="EdgeView 3D 全球攻击态势感知动态演示" width="100%" />

</div>

---

## 项目简介

**EdgeView** 是一款专注**纯被动防御**的 AI 欺骗防御蜜罐平台。它通过高拟真 Web / WordPress / 管理后台 / 数据库控制台 / MCP (Model Context Protocol) 诱饵入口，主动吸引并粘滞恶意扫描器与自主攻击型 AI Agent，在不实施任何反制或攻击行为的前提下：

- **识别自动化 AI 攻击者**：结合多维行为特征（MCP 握手与工具枚举、LLM 推理节奏、凭据回传、高频探测、敏感路径遍历等）对每个来源 IP 实时计算 `AI Agent Score`，自动区分 `AI Agent`、`疑似 AI`、`扫描器` 与普通来源，并按高水位持久化保存防止降级。命中已知 AI 攻击框架指纹时，控制台会直接标出具体框架名称（如 ARTEX、HexStrike、RedAmon）；未能识别具体框架的来源仍显示为 `AI Agent`。框架指纹改编自 [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)，许可见 `THIRD_PARTY_NOTICES.md`。
- **自适应迟滞消耗（Adaptive Tarpit）**：按威胁等级动态分级延迟响应与慢速流式回传（Slow Drip），精准拖慢自动化扫描与 Agent 迭代速度、消耗攻击侧 Token 与算力。
- **全链路证据沉淀**：所有请求头、载荷、拟真响应、OWASP 漏洞映射、攻击链阶段推进与模型开销自动持久化至内部 PostgreSQL 分析库（默认保留 180 天），支持完整证据回放。
- **标准威胁情报联动**：内置标准认证（`Authorization: Bearer` / `X-API-Key`）的增量拉取接口 `GET /api/v1/intel/ips`，可直接对接 SIEM、SOAR、WAF 或自动化封禁脚本，定期拉取最新踩中蜜罐的 IP、行为特征、判定评分与归属国家。

---

## 核心特性

| 模块 | 能力说明 |
| --- | --- |
| **3D 全球攻击态势大屏** | 零外部 CDN 依赖的原生 HiDPI `<canvas>` 3D 动态地球，实时渲染按攻击者分类着色的 3D 大圆飞线、雷达波纹、AI 优先高亮与 Top 地区联动筛选 |
| **中 / 英文双语控制台** | 登录页与管理后台全量支持 **中文 / English** 零刷新即时切换，明暗双主题自适应，严格满足 `script-src 'self'` CSP 安全策略 |
| **AI Agent 溯源与画像** | 单源 IP 完整杀伤链阶段追踪（侦察 → 踩点 → 获取凭据 → 工具利用），展示 AI 评分、命中信号、累计迟滞时长与估算 Token 消耗 |
| **高交互动态拟真诱饵** | 内置拟真企业博客 / WordPress / Adminer / `.env` / 凭据金丝雀与 MCP Bait Tools，支持对接本地 Ollama 或 OpenAI 兼容模型动态生成上下文连贯响应 |
| **自适应迟滞与防误伤** | 支持 `标准 / 激进 / 仅基础路由延迟` 三档在线热切换，最大单次延迟可调（1–30s），严格纯被动响应、不外连、不反制 |
| **企业级安全隔离** | PostgreSQL 仅绑定内部 Docker 网络不暴露宿主机端口；控制台支持登录限频、在线改密、IP/CIDR 白名单与 `SHA-256` 哈希化 API 令牌管理 |

---

## 产品交付界面预览

### 1. 全球攻击态势感知（3D 动态地球 · 实时动效 GIF）
![全球攻击态势感知动态演示](docs/assets/overview-zh.gif)

### 2. 中 / 英文双语一键切换（English SOC Console）
![Threat Posture English](docs/assets/overview-en.png)

### 3. 攻击溯源与 AI Agent 全链路画像（6 阶段杀伤链 + 评分仪表盘）
![攻击溯源](docs/assets/attribution.png)

### 4. 威胁日志与 OWASP 分类证据链（多协议 HTTP / HTTPS / MCP）
![威胁日志](docs/assets/threat-logs.png)

### 5. 威胁情报 API 接口与令牌管理（标准 Bearer / X-API-Key 认证）
![威胁情报 API 接口与令牌](docs/assets/intel-api.png)

### 6. 控制台安全登录页（暗色磨砂 + 双语切换）
![控制台登录页](docs/assets/login.png)

---

## 快速部署

### 环境要求
- Linux / macOS，已安装 **Docker** 与 **Docker Compose v2**

### 一键启动（生产推荐）

```bash
git clone https://github.com/secxh/edgeview.git
cd edgeview

# 1. 复制并配置环境变量（管理面板账号密码、白名单 IP、数据库密码、可选 LLM 密钥）
cp .env.example .env
cp .env.db.example .env.db
# 可选：接入 OpenAI 兼容或本地 Ollama 动态诱饵
# cp .env.llm.example .env.llm

# 2. 构建镜像并启动（PostgreSQL 仅监听内部网络，不对外暴露 5432 端口）
./deploy.sh
```

启动完成后：
- **诱饵暴露端口**：`80` (HTTP)、`443` (HTTPS)、`8001` (MCP Tarpit)
- **管理控制台**：`http://<服务器IP>:9443/`（需确保客户端出口 IP 已加入 `.env` 或控制台白名单）

更多部署、证书配置、升级与离线打包说明请参阅 [`DEPLOYMENT.md`](DEPLOYMENT.md)。

---

## 标准威胁情报 API 接口（定期拉取蜜罐命中 IP）

EdgeView 提供标准 HTTP 认证的威胁情报拉取接口，供 **SIEM / WAF / 防火墙联动脚本 / SOAR** 定时轮询：

- **Endpoint**：`GET /api/v1/intel/ips`
- **认证方式**（任选其一，拒绝 Query 参数明文传密钥）：
  - `Authorization: Bearer <YOUR_API_TOKEN>`
  - `X-API-Key: <YOUR_API_TOKEN>`
- **令牌获取**：登录管理后台 → **系统配置** → **威胁情报 API 接口与令牌** → 点击 **生成 API 令牌**（明文仅展示一次，服务端仅持久化 SHA-256 哈希）；亦可通过环境变量 `EDGEVIEW_DASHBOARD_API_TOKEN` 注入。

### 调用示例

```bash
curl -sS -H "Authorization: Bearer <YOUR_API_TOKEN>" \
  "http://<HOST>:9443/api/v1/intel/ips?since=1h&size=100"
```

### 查询参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `since` | `24h` | 起始时间：支持 `RFC3339`、`Unix 秒` 或相对时长（`15m` / `1h` / `24h` / `7d` / `30d` / `all`）。定时轮询可直接传入上次响应中的 `next_since` 实现增量拉取 |
| `class` | 全部 | 分类过滤：`ai`（含 `ai_agent` 与 `likely_ai_agent`）、`ai_agent`、`likely_ai_agent`、`scanner`、`unknown` |
| `country` | 全部 | ISO-2 国家/地区代码过滤（例如 `US`、`DE`、`SG`） |
| `min_score` | `0` | AI Agent 评分下限（`0–100`） |
| `page` / `size` | `1` / `100` | 分页参数，`size` 最大支持 `500` |

### 响应示例

```json
{
  "schema_version": "1.0",
  "generated_at": "2026-12-27T02:46:28Z",
  "next_since": "2026-12-26T07:56:39.001Z",
  "window": {
    "from": "2026-12-26T02:46:28Z",
    "to": "2026-12-27T02:46:29Z"
  },
  "pagination": {
    "page": 1,
    "size": 100,
    "total": 1,
    "has_more": false
  },
  "items": [
    {
      "ip": "203.0.113.42",
      "country": "United States",
      "country_code": "US",
      "class": "ai_agent",
      "agent_score": 85,
      "stage": "credential_obtained",
      "features": ["mcp_connect", "mcp_tools_list", "llm_pacing"],
      "protocols": ["HTTP", "MCP"],
      "user_agent": "python-httpx/0.27.2",
      "requests": 52,
      "alerts": 48,
      "surfaces": 2,
      "held_ms": 18420,
      "first_seen": "2026-12-26T06:10:15Z",
      "last_seen": "2026-12-26T07:56:39Z"
    }
  ]
}
```

识别出具体 AI 攻击框架时，条目会额外返回 `agent_type` 字段，例如 `"agent_type": "ARTEX"`。

---

## 安全与合规声明

- 本项目严格遵循**被动防御（Passive Defense Only）**设计原则：仅用于诱饵伪装、响应迟滞、取证记录与金丝雀告警，不包含任何反制攻击、恶意载荷或未授权外联行为。
- 请在合法授权的测试或生产隔离网络环境中部署，严禁将真实业务凭据或生产敏感数据写入诱饵模板。
- 项目基于 [GNU General Public License v3.0](LICENSE) 开源发布。

---

## 赞助支持 / Sponsor

如果 **EdgeView** 对您的安全运营、威胁狩猎或研究有所帮助，欢迎微信扫码请作者喝杯咖啡，感谢支持项目持续迭代！

<div align="center">
  <img src="docs/assets/sponsor-wechat.jpg" alt="微信收款码" width="260" />
  <br />
  <sub>微信赞赏 · 感谢支持开源安全项目</sub>
</div>
