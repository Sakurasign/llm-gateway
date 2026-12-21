# Sakura Gateway (LLM Gateway)

**一个生产取向的纯 Go 多模型 AI 接入网关**：统一 OpenAI Chat / OpenAI Responses / Anthropic Messages / Gemini / ChatGPT Codex 订阅 / WorkBuddy 订阅协议入口，内置 Sub2API 空闲优先调度、PostgreSQL 原子预扣结算与故障对账、GPT OAuth 自动提号与 2FA 加密托管/原页一键换绑、以及 **Cockpit Tools / Sub2API / CPA / Codex CLI** 配置互转与一键推送。

> 后端 Go 1.27 · PostgreSQL 18 · 纯 Go CDP 浏览器引擎（支持本机宿主机真实有头 Chrome/Edge 与 Docker 内置 Xvfb 有头 Chromium）
> 前端 Vue 3 · TypeScript · Element Plus · Vite

<p align="left">
  <img alt="Go" src="https://img.shields.io/badge/Go-1.27-00ADD8">
  <img alt="PostgreSQL" src="https://img.shields.io/badge/PostgreSQL-18-336791">
  <img alt="Vue" src="https://img.shields.io/badge/Vue-3%20+%20TS-42b883">
  <img alt="License" src="https://img.shields.io/badge/License-MIT-blue">
  <a href="https://github.com/Sakurasign/llm-gateway/actions/workflows/ci.yml">
    <img alt="CI" src="https://img.shields.io/badge/CI-GitHub%20Actions-2088FF">
  </a>
</p>

---

## 核心特性

### 1. 多协议转发与空闲优先调度
- **多协议统一入口**：支持 `/v1/models`、`/v1/chat/completions`、`/v1/responses`、`/v1/messages`（同时兼容无 `/v1` 前缀的 `/models`、`/responses` 等客户端请求），覆盖 OpenAI、Anthropic、Gemini、ChatGPT Codex 订阅池与 WorkBuddy 订阅池。
- **Sub2API 同款账号/分组管理与调度**：支持账号级一键获取订阅可用模型并勾选生效、分组支持模型自动同步、5h/7d 用量窗口刷新、Cron 定时可用性检测与自动恢复、IP 节点与本机直连质量检测；同池调度严格按 `Priority` → 空闲优先 → 粘性会话 → 负载率 → LRU 排序。
- **WorkBuddy 免费开放**：WorkBuddy 订阅池模型统一不设价格（`$0`），建池不校验官方定价目录，零余额用户可直接调用，且底层强约束禁止人工对账对免费请求扣费。
- **原子计费与恢复日志**：付费渠道采用 PostgreSQL 行锁预扣 + 实耗结算（微美元整数精度），配合磁盘恢复日志防止断流/崩溃漏结算。

### 2. GPT 账号 OAuth 提号、自动接码、配置互转与一键推送
- **双路径 OAuth 授权**：
  - **本机浏览器手动三步授权**（账号管理 → 添加账号）：直接在本机真实浏览器登录并粘贴 `http://localhost:1455/auth/callback?...` 回调链接入池，适合任意 Docker/远程部署环境。
  - **有头无痕浏览器全自动提号**（GPT / Codex 工具）：自动完成邮箱/密码/2FA/短信接码与 OAuth 回调捕获，入池后自动默认绑定授权时使用的代理节点。
- **自动手机短信接码**：集成 `chataiapi.online`（兼容 OpenAPI Key 与网页卡密），遇到 OpenAI 手机验证时自动取美国号、选 `+1`、预启动 1.5 秒自适应轮询收码并回填，不可用或 60 秒未收码自动换号（最多 5 次）。
- **智能粘贴解析**：支持 `邮箱----密码----2FA`、`--` 混用、中文标签及含 `https://2fa.live/tok/<密钥>` / 接码 URL 等多格式文本，**纯本地精准提取账号、密码与 Base32 2FA 密钥**（零外发网络请求）。
- **四格式无损互转与一键推送**：支持 **Cockpit Tools**、**Sub2API（`sub2api-data` v1）**、**CPA（`codex-邮箱-plus.json`）** 与 **Codex CLI（`auth.json`）** 一键互转、双向导入，以及提取后自动/全站一键推送到 **Sub2API / CPA / Cockpit Tools**。

### 3. 独立 GPT 2FA 加密管理与原页一键换绑
- **AES-256-GCM 加密托管库**：独立「GPT 2FA 管理」页面，密码与 TOTP 种子经 AES-256-GCM + AAD `(owner_id, email)` 加密落库，乐观锁并发保护，前端与日志绝不回显明文密码。
- **免邮箱即时取码与实时动态码**：顶部支持直接粘贴 2FA 密钥（纯 Base32 / `2fa.live` 链接 / `otpauth://`）立刻获取 6 位验证码；列表实时展示 6 位 TOTP 验证码与倒计时。
- **ChatGPT 2026 四步中文换绑与防锁号保护**：自动清理新账号欢迎弹窗、直达左下角头像 →「设置」→「账户安全与登录」（防误点「活动会话 / 安全与健康」），原页移除旧验证器并自动完成四步向导静默提取新密钥、回填新 6 位验证码；宿主机有头模式下**一旦点击移除旧 2FA，在新 2FA 确认生效前即使报错或取消也绝不关闭已登录浏览器窗口**，避免一次性邮箱账号锁死。
- **网关自身安全**：支持本地管理员与用户的 TOTP 两步验证及一次性恢复码。

---

## 安装与部署方式

部署前请先准备环境变量文件 `.env`：

1. 复制环境变量模板：

```bash
cp .env.example .env
```

2. 编辑 `.env`，**必须填写**以下四个无默认值的密钥/凭据：

```env
POSTGRES_PASSWORD=        # PostgreSQL 强密码
SAKURA_DATA_KEY=          # 64 位十六进制（32 字节）AES-256-GCM 主密钥，可用 openssl rand -hex 32 生成
SAKURA_ADMIN_USERNAME=    # 首次启动创建的超级管理员用户名
SAKURA_ADMIN_PASSWORD=    # 首次启动创建的超级管理员密码（至少 6 位）
```

> **安全说明**：仓库不内置任何默认管理员账号或密码。首次启动空库时，网关按 `.env` 中的 `SAKURA_ADMIN_USERNAME` 和 `SAKURA_ADMIN_PASSWORD` 创建超级管理员；后续重启不会覆盖已有账号。请妥善备份 `SAKURA_DATA_KEY`，丢失将导致库中已加密凭据无法解密。

---

### 方式一：混合模式（Docker PostgreSQL + 本机宿主机有头网关，推荐）

> **架构**：数据库（`sakura-postgres`）跑在 Docker 容器里保证环境干净；网关（`gateway-go.exe`）直接跑在本机宿主机上，调用本机真实的 Chrome / Edge 桌面窗口。
>
> **适用场景**：高频跑 **GPT OAuth 全自动提号 / 接码 / 自动换绑 2FA**。真实桌面显卡与官方浏览器指纹过 Cloudflare 最稳，支持直接操作桌面窗口，且完整启用「移除旧 2FA 后出错绝不关窗」防锁号保护。

**前置依赖**：
- Docker Desktop（仅用于运行 PostgreSQL 18 数据库容器 `sakura-postgres`）
- Go 1.27+（编译宿主机版 `gateway-go.exe`）
- Node.js 20+（首次构建 `gateway-console/dist`）
- 本机已安装 Google Chrome 或 Microsoft Edge

**启动步骤（Windows PowerShell）**：

```powershell
# 1. 构建前端控制台静态产物（首次或前端代码更新后执行）
cd gateway-console
npm ci
npm run build
cd ..

# 2. 启动 Docker PostgreSQL 并编译、启动本机宿主机有头网关
.\start-host-headed.ps1 -Rebuild

# 3. 验证服务健康
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:18081/healthz
# {"status":"UP"}
```

**常用运维命令**：

```powershell
# 仅重启宿主机网关（无需重新编译时）
.\start-host-headed.ps1

# 停止宿主机网关（保留 PostgreSQL 数据容器）
.\stop-host-headed.ps1
```

> 如需使用本机代理（如 `http://127.0.0.1:7890`），在 `.env` 中设置 `SAKURA_ALLOW_PRIVATE_PROXY=1`，然后在管理台「IP 管理」添加出站代理节点即可；一键授权后账号会自动默认绑定所选代理节点。

---

### 方式二：Docker Compose 全容器部署（内置 Xvfb 有头 Chromium + 中文字体）

> **架构**：Go 网关、Vue 控制台、PostgreSQL 18 以及 **Xvfb 虚拟有头 Chromium + Noto 中文字体**全部打包在 Docker 容器内，零宿主机 Go/Node/Chrome 依赖，跨 Windows / macOS / Linux 一键启动。
>
> 需要 Docker Engine / Docker Desktop 及 Docker Compose v2。

```bash
# 1. 一键构建并启动全容器服务（网关内置 Xvfb 有头 Chromium + 中文字体）
docker compose up -d --build
docker compose ps

# 2. 验证服务健康
curl http://127.0.0.1:18081/healthz
# {"status":"UP"}
```

浏览器打开 `http://127.0.0.1:18081/`（默认仅绑定 `127.0.0.1`，可在 `.env` 通过 `GATEWAY_PORT` 调整）。

**Docker 全容器部署补充说明**：
- **默认有头运行**：容器启动时自动拉起虚拟显示器 `Xvfb :99`，Chromium 默认以真正的有头模式运行（不带 `--headless=new`），降低风控概率；遇到人机验证时可在控制台「查看实时画面」远程点击通过（如需回退无头模式，在 `.env` 设置 `SAKURA_BROWSER_FORCE_HEADLESS=1`）。
- **本机浏览器直接授权**：也可以在「账号管理 → 添加账号 → OAuth 授权」直接用自己电脑的浏览器打开授权链接，登录后粘贴 `http://localhost:1455/auth/callback?...` 回调链接完成入池。
- **容器访问宿主机本地代理**：如果代理软件（如 Clash / v2rayN）跑在宿主机上，容器内请填写 `http://host.docker.internal:<端口>`（不能填 `127.0.0.1`），同时开启代理软件的「允许局域网连接」并在 `.env` 中设置 `SAKURA_ALLOW_PRIVATE_PROXY=1`。

---

## 项目结构

```text
gateway-go/            纯 Go 后端（HTTP 路由、转发、调度、计费、CDP 提号/换绑 2FA、加密托管库、配置互转与推送）
gateway-console/       Vue 3 + TypeScript + Element Plus 管理控制台
start-host-headed.ps1  Windows 宿主机有头桌面模式一键编译与启动脚本
stop-host-headed.ps1   Windows 宿主机网关停止脚本
Dockerfile.gateway     多阶段纯 Go + Vue + Alpine Xvfb 有头 Chromium + 中文字体非 root 镜像
docker-compose.yml     纯 Go 网关 + PostgreSQL 18 编排文件
.env.example           环境变量配置模板（不含任何敏感值）
docs/                  架构、协议、路由计费与运维文档
```

## 本地开发与测试

```bash
# Go 后端检查与单测
cd gateway-go
go vet -mod=readonly ./...
go test -mod=readonly -count=1 ./...

# Vue 控制台类型检查与构建
cd ../gateway-console
npm ci
npm run build
```

## 安全与合规

- 所有上游 API Key、订阅 OAuth 凭据及 GPT 托管密码/2FA 种子均采用 AES-256-GCM 加密存储，不输出至日志或未授权响应。
- 仅在受控内网或配合 HTTPS 反向代理、IP 白名单与限流策略的环境下对外暴露。
- 本项目仅用于合法的 AI API 聚合与自托管网关场景，请遵守各上游服务商的服务条款。

## 许可证

[MIT](LICENSE)
