# Sakura Gateway (LLM Gateway)

**一个生产取向的纯 Go 多模型 AI 接入网关**：统一 OpenAI Chat / OpenAI Responses / Anthropic Messages / Gemini / ChatGPT Codex 订阅 / WorkBuddy 订阅协议入口，内置 Sub2API 空闲优先调度、PostgreSQL 原子预扣结算与故障对账、GPT OAuth 自动提号与 2FA 加密托管/原页一键换绑、以及 **Cockpit Tools / Sub2API / CPA / Codex CLI** 配置互转与一键推送。

> 后端 Go 1.27 · PostgreSQL 18 · 纯 Go CDP 浏览器引擎（支持 Windows 宿主机有头无痕 Chrome/Edge 与 Docker Alpine 无头 Chromium）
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
- **多协议统一入口**：支持 `/v1/chat/completions`、`/v1/responses`、`/v1/messages`，覆盖 OpenAI、Anthropic、Gemini、ChatGPT Codex 订阅池与 WorkBuddy 订阅池。
- **Sub2API 空闲优先调度**：同池多账号优先分配空闲账号（并发水位低优先），全忙时按会话亲和与顺序回退，429/402 自动记录账号/模型级冷却。
- **WorkBuddy 免费开放**：WorkBuddy 订阅池模型统一不设价格（`$0`），建池不校验官方定价目录，零余额用户可直接调用，且底层强约束禁止人工对账对免费请求扣费。
- **原子计费与恢复日志**：付费渠道采用 PostgreSQL 行锁预扣 + 实耗结算（微美元整数精度），配合磁盘恢复日志防止断流/崩溃漏结算。

### 2. GPT 账号 OAuth 提号、配置互转与一键推送
- **有头无痕浏览器自动提号**：输入账号、密码与 2FA（或无密码邮箱一次性验证码登录 + 邮箱 API 自动接码轮询），默认以无痕模式（`--incognito` / `--inprivate`）启动独立浏览器完成 OAuth 令牌提取，并自动写入 Codex 订阅账号池。
- **智能粘贴解析**：支持 `邮箱----密码----2FA`、`--` 混用、中文标签及含 `https://2fa.live/tok/<密钥>` / 接码 URL 等多格式文本，**纯本地精准提取账号、密码与 Base32 2FA 密钥**（零外发网络请求）。
- **四格式无损互转与一键推送**：支持 **Cockpit Tools**、**Sub2API（`sub2api-data` v1）**、**CPA（`codex-邮箱-plus.json`）** 与 **Codex CLI（`auth.json`）** 一键互转、双向导入，以及提取后自动/全站一键推送到 **Sub2API / CPA / Cockpit Tools**。
- **控制台选项记忆**：出站代理、目标账号池、互转/导出格式与常用选项均在浏览器本地持久化记忆，刷新不重置。

### 3. 独立 GPT 2FA 加密管理与原页一键换绑
- **AES-256-GCM 加密托管库**：独立「GPT 2FA 管理」页面，密码与 TOTP 种子经 AES-256-GCM + AAD `(owner_id, email)` 加密落库，乐观锁并发保护，前端与日志绝不回显明文密码。
- **免邮箱即时取码与实时动态码**：顶部支持直接粘贴 2FA 密钥（纯 Base32 / `2fa.live` 链接 / `otpauth://`）立刻获取 6 位验证码；列表实时展示 6 位 TOTP 验证码与倒计时。
- **ChatGPT 安全页原页换绑 2FA**：自动进入「设置 → 账号安全与登录」，关闭旧 `Authenticator app` 开关并确认移除后，**不退出当前页立即重开开关**、从「关联验证器应用」弹窗直接提取新 Base32 密钥并自动填入新 6 位验证码完成绑定，直接返回新 2FA 密钥与实时 6 位验证码并在原卡片覆写更新。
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

### 方式一：Windows 宿主机有头桌面模式（推荐用于 GPT 自动提号与 2FA 换绑）

> 如果需要使用 **GPT 账号 OAuth 提号 / 自动换绑 2FA**，推荐在 Windows 宿主机直接运行 `gateway-go.exe` 并复用 Docker 中的 PostgreSQL 18：遇到人机验证时会在桌面弹出真实无痕 Chrome/Edge 窗口供手动正常点击通过，避免 Docker 内无头 Alpine Chromium 出现循环人机验证的问题。

**前置依赖**：
- Docker Desktop（用于运行 PostgreSQL 18 数据库容器 `sakura-postgres`）
- Go 1.24+（编译宿主机版 `gateway-go.exe`）
- Node.js 20+（首次构建 `gateway-console/dist`）
- 本机已安装 Google Chrome 或 Microsoft Edge

**启动步骤（PowerShell）**：

```powershell
# 1. 构建前端控制台静态产物（首次或前端代码更新后执行）
cd gateway-console
npm ci
npm run build
cd ..

# 2. 启动 Docker PostgreSQL 并编译、启动 Windows 宿主机有头网关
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

> 如需使用本地代理（如 `http://127.0.0.1:7890`），可在 `.env` 中设置 `SAKURA_ALLOW_PRIVATE_PROXY=1`，然后在管理台「IP 管理」添加出站代理节点。

---

### 方式二：Docker Compose 全容器部署（适合 Linux 服务器 / 纯 API 转发）

需要 Docker Engine / Docker Desktop 及 Docker Compose v2。

```bash
# 1. 构建并启动纯 Go 网关（内置 Alpine Chromium 无头引擎）+ PostgreSQL 18
docker compose up -d --build
docker compose ps

# 2. 验证服务健康
curl http://127.0.0.1:18081/healthz
# {"status":"UP"}
```

浏览器打开 `http://127.0.0.1:18081/`（默认仅绑定 `127.0.0.1`，可在 `.env` 通过 `GATEWAY_BIND` / `GATEWAY_PORT` 调整）。

---

## 项目结构

```text
gateway-go/            纯 Go 后端（HTTP 路由、转发、调度、计费、CDP 提号/换绑 2FA、加密托管库、配置互转与推送）
gateway-console/       Vue 3 + TypeScript + Element Plus 管理控制台
start-host-headed.ps1  Windows 宿主机有头桌面模式一键编译与启动脚本
stop-host-headed.ps1   Windows 宿主机网关停止脚本
Dockerfile.gateway     多阶段纯 Go + Vue + Alpine Chromium 136 非 root 镜像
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
