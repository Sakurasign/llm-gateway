# Sakura Gateway (LLM Gateway)

**一个生产取向的纯 Go 多模型 AI 接入网关**：统一 OpenAI Chat / OpenAI Responses / Anthropic Messages / Gemini / ChatGPT Codex 订阅 / WorkBuddy 订阅协议入口，内置 Sub2API 空闲优先调度、PostgreSQL 原子预扣结算与故障对账、GPT OAuth 自动提号与 2FA 加密托管/一键换绑、以及 Sub2API / Cockpit Tools / Codex CLI 配置互导。

> 后端 Go 1.27 · PostgreSQL 18 · 纯 Go CDP 无头浏览器引擎（内置 Alpine Chromium）
> 前端 Vue 3 · TypeScript · Element Plus · Vite

<p align="left">
  <img alt="Go" src="https://img.shields.io/badge/Go-1.27-00ADD8">
  <img alt="PostgreSQL" src="https://img.shields.io/badge/PostgreSQL-18-336791">
  <img alt="Vue" src="https://img.shields.io/badge/Vue-3%20+%20TS-42b883">
  <img alt="License" src="https://img.shields.io/badge/License-MIT-blue">
  <a href="https://github.com/Sakurasign/llm-gateway/actions/workflows/ci.yml">
    <img alt="CI" src="https://github.com/Sakurasign/llm-gateway/actions/workflows/ci.yml/badge.svg">
  </a>
</p>

---

## 核心特性

### 1. 多协议转发与空闲优先调度
- **多协议统一入口**：支持 `/v1/chat/completions`、`/v1/responses`、`/v1/messages`，覆盖 OpenAI、Anthropic、Gemini、ChatGPT Codex 订阅池与 WorkBuddy 订阅池。
- **Sub2API 空闲优先调度**：同池多账号优先分配空闲账号（并发水位低优先），全忙时按会话亲和与顺序回退，429/402 自动记录账号/模型级冷却。
- **WorkBuddy 免费开放**：WorkBuddy 订阅池模型统一不设价格（`$0`），建池不校验官方定价目录，零余额用户可直接调用，且底层强约束禁止人工对账对免费请求扣费。
- **原子计费与恢复日志**：付费渠道采用 PostgreSQL 行锁预扣 + 实耗结算（微美元整数精度），配合磁盘恢复日志防止断流/崩溃漏结算。

### 2. GPT 账号 OAuth 提号与配置导出
- **免手动登录后台提号**：输入账号、密码与 2FA（单条或批量），由网关后台无头浏览器完成登录与 OAuth 令牌提取，默认自动写入已启用的 Codex 订阅账号池（无可用池时自动创建）。
- **智能粘贴解析**：支持直接粘贴含 `https://2fa.live/tok/<密钥>`、无关网址或杂项列的整段文本，**纯本地剥离无关前缀与干扰文本**（零外发网络请求），精准识别邮箱、密码与 Base32 2FA 密钥。
- **多格式一键导出**：支持顶部快捷按钮一键导出全站可用账号为 **Sub2API（`sub2api-data` v1）**、**Cockpit Tools（`cockpit_tools`）** 及 **Codex CLI（`auth.json`）** 配置，并支持双向导入。

### 3. 独立 GPT 2FA 加密管理与一键换绑
- **AES-256-GCM 加密托管库**：独立「GPT 2FA 管理」页面，密码与 TOTP 种子经 AES-256-GCM + AAD `(owner_id, email)` 加密落库，乐观锁并发保护，前端与日志绝不回显明文密码。
- **实时 6 位动态码与二维码**：列表实时展示 6 位 TOTP 验证码与倒计时，支持查看/复制密钥与二维码。
- **一键换绑 2FA**：单次登录自动完成旧 2FA 解绑 → 提取新密钥 → TOTP 校验生效 → 捕获恢复码 → 同步更新托管库与导出配置。
- **网关自身安全**：支持本地管理员与用户的 TOTP 两步验证及一次性恢复码。

---

## Docker Compose 快速部署（推荐）

需要 Docker Engine / Docker Desktop 及 Docker Compose v2。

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

3. 构建并启动纯 Go 网关 + PostgreSQL 18：

```bash
docker compose up -d --build
docker compose ps
```

4. 验证服务健康并访问管理台：

```bash
curl http://127.0.0.1:18081/healthz
# {"status":"UP"}
```

浏览器打开 `http://127.0.0.1:18081/`（默认仅绑定 `127.0.0.1`，可在 `.env` 通过 `GATEWAY_BIND` / `GATEWAY_PORT` 调整）。

---

## 项目结构

```text
gateway-go/         纯 Go 后端（HTTP 路由、转发、调度、计费、CDP 提号/换绑 2FA、加密托管库）
gateway-console/    Vue 3 + TypeScript + Element Plus 管理控制台
Dockerfile.gateway  多阶段纯 Go + Vue + Alpine Chromium 136 非 root 镜像
docker-compose.yml  纯 Go 网关 + PostgreSQL 18 编排文件
.env.example        环境变量配置模板（不含任何敏感值）
docs/               架构、协议、路由计费与运维文档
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
