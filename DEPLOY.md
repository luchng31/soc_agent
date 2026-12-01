# SOC-Agent 部署文档

适用对象：在一台全新的 Linux 机器上部署本项目。推荐使用 **Docker Compose（方式一）**，无 Docker 环境时使用 **原生部署（方式二）**。

---

## 1. 架构概览

| 组件 | 镜像/进程 | 端口 | 说明 |
|---|---|---|---|
| api | 应用镜像（FastAPI + uvicorn） | 8080（对外） | REST API + Web 控制台（`web/` 静态页面挂在 `/`） |
| worker | 应用镜像（`python -m app_w6.worker`） | - | Redis Streams 调查任务消费者 |
| migrate | 应用镜像（`python -m app_w6.migrate`） | - | 一次性初始化：建表、Neo4j 约束、MinIO bucket、Redis 消费组、demo 数据 |
| postgres | postgres:16-alpine | 内部 5432 | 主数据库 |
| neo4j | neo4j:5-community | 内部 7687 | 图数据库（heap 256m–512m，pagecache 256m） |
| redis | redis:7-alpine（AOF 开启） | 内部 6379 | 任务队列 + 限流 |
| minio | pgsty/silo（MinIO 社区分支 Silo） | 9000 / 9001（对外） | 对象存储（原始告警 / 报告）。**注意：MinIO 官方已从 Docker Hub 删除社区版镜像，故使用社区维护分支 Silo** |
| opa | openpolicyagent/opa | 内部 8181 | 授权策略（`policies/` 目录只读挂载） |

数据卷：`pgdata`、`neo4jdata`、`redisdata`、`miniodata`（named volumes，升级容器不丢数据）。

---

## 2. 机器要求

- Linux x86_64，内核 ≥ 5.x（Ubuntu 22.04 / Debian 12 均可）
- **Docker ≥ 24 与 Docker Compose v2 插件**（`docker compose version` 可验证）
- 内存 ≥ 4 GB（Neo4j + Postgres + 应用同机运行）
- 磁盘 ≥ 20 GB（含镜像与数据卷）
- 出网能力：拉取镜像、访问 LLM API（默认 `https://api.deepseek.com/v1`）
- 需要开放的端口：**8080**（API/Web）、**9000/9001**（MinIO，仅内网时建议用防火墙限制来源）

---

## 3. 方式一：Docker Compose 部署（推荐）

### 3.1 获取代码

```bash
git clone <你的仓库地址> /opt/soc-agent
cd /opt/soc-agent
```

### 3.2 编写环境变量文件

在仓库根目录创建 `.env`（compose 会自动读取，用于变量插值）：

```dotenv
# ---- 必填：人工登录账号（PBKDF2 在启动时自动加盐计算）----
SOC_HUMAN_USERNAME=admin
SOC_HUMAN_PASSWORD=请改成强密码

# ---- 必填：会话签名密钥（缺失时密码登录返回 503 SESSION_NOT_CONFIGURED）----
# 生成方式：python3 -c "import secrets; print(secrets.token_hex(32))"
SOC_SESSION_SECRET=

# ---- 必填：LLM API Key（不配则 Agent 调查功能不可用，其余功能正常）----
SOC_LLM_API_KEY=
# 可选：默认 DeepSeek
# SOC_LLM_BASE_URL=https://api.deepseek.com/v1
# SOC_LLM_MODEL=deepseek-chat

# ---- 生产环境建议全部修改（compose 内置的只是实验室默认值）----
SOC_DB_USER=socagent
SOC_DB_PASSWORD=请改成强密码
SOC_DB_NAME=socagent
SOC_NEO4J_PASSWORD=请改成强密码
SOC_MINIO_ACCESS_KEY=socagent
SOC_MINIO_SECRET_KEY=请改成强密码
SOC_SERVICE_TOKEN=请改成随机串   # 机器间调用令牌，用于告警接入与 smoke 测试

# ---- HTTPS 反代时打开 ----
# SOC_SESSION_COOKIE_SECURE=1
# SOC_FORWARDED_ALLOW_IPS=反向代理所在网段，如 172.16.0.0/12 或具体 IP
```

### 3.3 启动

```bash
docker compose up -d --build
```

启动顺序由 `depends_on` 保证：postgres/neo4j/redis 健康检查通过 → **migrate** 一次性执行（含 demo 数据种子，`SOC_SEED_DEMO=1`）→ api 与 worker 启动。

```bash
# 观察状态：migrate 应显示 exited (0)
docker compose ps
docker compose logs -f migrate api
```

### 3.4 验证

```bash
curl -fsS http://127.0.0.1:8080/healthz
# 期望 {"status":"ok",...}

# 端到端冒烟（告警接入 → 建案 → 分诊 → 审计链 → 报告）
SOC_SERVICE_TOKEN=<.env 中的 SOC_SERVICE_TOKEN> scripts/w6_smoke.sh http://127.0.0.1:8080
```

浏览器访问 `http://<主机>:8080/` 进入 Web 控制台，用 `SOC_HUMAN_USERNAME / SOC_HUMAN_PASSWORD` 登录。

### 3.5 常用运维命令

```bash
docker compose restart api worker   # 重启应用（数据卷不受影响）
docker compose down                 # 停止（保留数据）
docker compose down -v              # 停止并删除全部数据（慎用）
docker compose pull && docker compose up -d --build   # 升级
```

---

## 4. 方式二：原生部署（无 Docker）

此模式使用 **SQLite 兜底**（`var/soc.db`），Neo4j/Redis/MinIO/OPA 默认关闭，适合单机轻量运行；需要全功能时自行安装并打开对应 `SOC_*_ENABLED=1`。

### 4.1 安装

```bash
# 需要 Python 3.12（与 CI 一致）
apt-get update && apt-get install -y python3.12 python3.12-venv
git clone <你的仓库地址> /opt/soc-agent
cd /opt/soc-agent
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### 4.2 环境变量

写入 `/etc/soc-agent/soc.env`（保留仓库内的实验室默认值即可跑通最小栈）：

```dotenv
SOC_ENV=prod
SOC_HUMAN_USERNAME=admin
SOC_HUMAN_PASSWORD=请改成强密码
SOC_SESSION_SECRET=<python3 -c "import secrets; print(secrets.token_hex(32))">
SOC_LLM_API_KEY=<你的 key>
```

### 4.3 初始化并启动

```bash
cd /opt/soc-agent
set -a; source /etc/soc-agent/soc.env; set +a

# 建表 + 检查点 schema（demo 数据按需：SOC_SEED_DEMO=1）
.venv/bin/python -m app_w6.migrate

# API（前台验证）
.venv/bin/uvicorn app_w6.main:app --host 0.0.0.0 --port 8080

# Worker（另开终端）
.venv/bin/python -m app_w6.worker
```

### 4.4 systemd 常驻（生产建议）

仓库 `deploy/systemd/` 目前只提供 retention 定时任务单元，api/worker 可按以下模板创建 `/etc/systemd/system/soc-api.service`：

```ini
[Unit]
Description=SOC-Agent API
After=network-online.target
Wants=network-online.target

[Service]
User=soc-agent
Group=soc-agent
WorkingDirectory=/opt/soc-agent
EnvironmentFile=/etc/soc-agent/soc.env
ExecStart=/opt/soc-agent/.venv/bin/uvicorn app_w6.main:app --host 0.0.0.0 --port 8080
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/soc-worker.service` 同理，`ExecStart=/opt/soc-agent/.venv/bin/python -m app_w6.worker`。

```bash
useradd --system --create-home soc-agent
chown -R soc-agent:soc-agent /opt/soc-agent
systemctl daemon-reload
systemctl enable --now soc-api.service soc-worker.service
```

### 4.5 数据保留定时任务（两种部署方式均适用，原生模式标配）

```bash
cp deploy/systemd/soc-retention.{service,timer} /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now soc-retention.timer
# 每天 03:15 执行 scripts/retention.py --apply（过期结案数据脱敏/清理）
```

---

## 5. 部署后验收清单

- [ ] `curl http://127.0.0.1:8080/healthz` 返回 `status=ok`
- [ ] `scripts/w6_smoke.sh` 全部 PASS（health / ingest / case / triage / audit / report）
- [ ] Web 控制台可用账号密码登录
- [ ] `docker compose ps`（或 `systemctl status`）中所有服务无重启循环
- [ ] 已修改所有默认口令（DB/Neo4j/MinIO/service token）

## 6. 备份与恢复

```bash
# 备份（PG 走 pg_dump --format=custom，SQLite 走在线备份；生成 SHA-256 manifest）
SOC_BACKUP_DIR=/var/backups/soc-agent .venv/bin/python scripts/backup.py
# 注意：PG 备份要求执行机装有 pg_dump 客户端

# 恢复（破坏性操作，校验 manifest 后执行）
.venv/bin/python scripts/restore.py --backup /var/backups/soc-agent/<时间戳目录> --confirm
```

MinIO 中的对象不在 `backup.py` 覆盖范围内，需另行配置 MinIO 生命周期/复制策略。

## 7. 关键配置速查

| 变量 | 默认 | 说明 |
|---|---|---|
| `SOC_AUTH_MODE` | `password` | `password`（账号密码+会话）或 `static`（静态令牌）等 |
| `SOC_SESSION_TTL_SECONDS` | `28800` | 会话有效期（8h） |
| `SOC_RATE_LIMIT_PER_MINUTE` | `120` | 全局限流；登录单独 `SOC_RATE_LIMIT_LOGIN_PER_MINUTE=10` |
| `SOC_LLM_TIMEOUT` | `120` | LLM 超时；队列 reclaim 间隔自动取其 +60s，一般无需设 `SOC_QUEUE_RECLAIM_IDLE_MS` |
| `SOC_AGENT_MAX_WALL_CLOCK` | `120` | 单次调查墙钟上限（秒） |
| `SOC_INVESTIGATION_AUTO` | `0` | 告警自动触发调查 |
| `SOC_MAX_REQUEST_BODY` | `2097152` | 请求体上限（2 MB） |

完整变量清单见 `app_w6/config.py` 与 `compose.yaml` 的 `x-app-env` 段。

## 8. 常见问题

| 现象 | 原因与处理 |
|---|---|
| `minio/minio` 拉取报 `not found` | MinIO 已从 Docker Hub 删除社区版镜像，本项目已改用社区分支 Silo：`pgsty/silo:RELEASE.2026-11-12T00-00-00Z`（持续维护，兼容 S3 API 与原数据格式）。拉取慢时走加速器即可（Docker Hub 源） |
|---|---|
| 密码登录返回 503 `SESSION_NOT_CONFIGURED` | 未设置 `SOC_SESSION_SECRET` |
| 登录接口 429 | 触发登录限流（10 次/分钟），稍后再试 |
| Agent 调查报 LLM 认证错误 | `SOC_LLM_API_KEY` 未配置或失效 |
| api 容器反复重启 | 先看 `docker compose logs migrate`：迁移失败会阻断 api/worker 启动 |
| 反代后 Cookie 不带 Secure / 重定向异常 | 置 `SOC_SESSION_COOKIE_SECURE=1`，并把反代 IP 加入 `SOC_FORWARDED_ALLOW_IPS`（uvicorn `--proxy-headers` 已开启） |
| `w6_smoke.sh` 401 | smoke 用 `SOC_SERVICE_TOKEN` 做 Bearer 认证，确认与 `.env` 一致 |
