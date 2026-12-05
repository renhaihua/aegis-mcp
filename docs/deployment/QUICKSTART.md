# AegisMCP 快速上手（QUICKSTART）

本指南提供三种部署方式，任选其一即可在数分钟内跑起 AegisMCP：
**单二进制本地运行**、**Docker Compose**、**离线包 + systemd**。

AegisMCP 双端：

| 组件 | 默认端口 | 说明 |
|---|---|---|
| `aegis-server` | Web/REST `:8080`、MCP 网关 `:9090` | Web 控制台 + REST API + 统一 MCP 网关（`/mcp`、`/sse`、`/message`） |
| `aegis-agent` | `:9100` | 节点执行器，承载构建/上传/重启/探活/抓日志/回滚等运维动作 |

---

## 0. 首次启动与管理员密码

**首次启动会自动创建管理员账号，初始密码打印在 `aegis-server` 的启动日志中：**

```text
[aegis-server] INITIAL ADMIN CREATED -> username: admin | password: <随机密码> (must change on first login)
```

- 用户名固定为 `admin`，密码仅此一次打印，请立即复制；
- **首次登录后系统会强制修改密码**（`MustChangePwd`），修改后旧密码失效；
- 初始密码不会以明文持久化，仅存于数据库；忘记密码需由管理员在控制台重置或重建数据。

登录成功后获得 JWT：

```bash
curl -s -X POST http://127.0.0.1:8080/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<你的密码>"}' | jq .
# => {"access_token":"...","refresh_token":"...","user":{...}}
```

后续调用 REST API 使用 `Authorization: Bearer <access_token>`。
MCP 网关的鉴权走独立的 **Agent Token**，见 [AI_AGENT_INTEGRATION.md](./AI_AGENT_INTEGRATION.md)。

---

## 方式一：单二进制本地运行（最轻量）

前置：Go 1.25+、Node.js（仅构建前端需要）。

```bash
# 1. 构建前端 + 双端二进制
make build-web
make build

# 2. 准备配置
cp aegis.yaml.example aegis.yaml
cp aegis-agent.yaml.example aegis-agent.yaml

# 3. 设置主密钥（加密 DB 中的 JWT Secret / 节点 Token / 上游凭据）
export AEGIS_MASTER_KEY=$(openssl rand -hex 32)
# 或写入 0600 文件后：export AEGIS_MASTER_KEY_FILE=/path/to/master.key

# 4. 把 aegis-agent.yaml 中的占位 Token 替换为强随机值（>= 32 字节）
AGENT_TOKEN=$(openssl rand -hex 32)
sed -i.bak "s|REPLACE_WITH_STRONG_RANDOM_TOKEN|$AGENT_TOKEN|" aegis-agent.yaml

# 5. 启动 Server（Web :8080，MCP :9090）
./bin/aegis-server -config aegis.yaml

# 6.（可选）启动一个 Agent 节点执行器
./bin/aegis-agent -config aegis-agent.yaml
```

- 浏览器打开 <http://127.0.0.1:8080>，用日志中打印的初始密码登录；
- 健康检查：`curl -s http://127.0.0.1:8080/api/health`；
- 停止：Ctrl+C（SIGINT/SIGTERM 会优雅退出）。

> `aegis-server` 为单二进制，前端静态资源已通过 `web/embed.go` 内嵌，无需单独部署 Web。
> **主密钥必须持久化**：未设置时服务会用临时密钥启动（日志有安全警告），重启后已加密数据无法解密。
> Agent 若仍使用占位 Token 会直接拒绝启动。

---

## 方式二：Docker Compose（推荐演示/单机）

前置：Docker + Docker Compose。

```bash
# 1. 生成密钥环境变量（必须，否则 compose 会拒绝启动）
cp .env.example .env
sed -i.bak "s|^AEGIS_MASTER_KEY=.*|AEGIS_MASTER_KEY=$(openssl rand -hex 32)|" .env
sed -i.bak "s|^AEGIS_AGENT_TOKEN=.*|AEGIS_AGENT_TOKEN=$(openssl rand -hex 32)|" .env

# 2. 构建镜像并以服务方式启动 aegis-server
docker compose up -d --build

# 3. 查看初始管理员密码
docker compose logs -f aegis-server

# 4. 浏览器打开 http://127.0.0.1:8080
```

- `AEGIS_MASTER_KEY` 用于加密数据库中的 JWT Secret / 节点 Token / 上游凭据，**请备份 `.env`**；
- `AEGIS_AGENT_TOKEN` 是启用 Agent 节点时使用的鉴权令牌，需与 Server 端登记的 token 一致；

常用命令：

```bash
docker compose ps
docker compose logs -f aegis-server
docker compose restart aegis-server
docker compose down            # 停止并删除容器（保留数据卷）
docker compose down -v         # 停止并删除容器与数据卷（谨慎）
```

- 数据持久化在命名卷 `aegis-data`，挂载于容器 `/var/lib/aegis`（SQLite 与构建产物）；
- `deploy/aegis.yaml` 以只读方式挂载为容器内配置，可替换为自定义配置；
- 如需节点执行器：`docker compose --profile agent up -d`（默认隐藏，端口 `9100`）。

镜像名称默认为 `aegis-mcp:latest`，可按实际发布地址在 `docker-compose.yml` 中修改。

---

## 方式三：离线包 + systemd（生产/内网推荐）

前置：Linux（amd64 或 arm64）、root 或 sudo。

```bash
# 1. 在能访问代码的机器上打包
make package            # 等价于 make dist，产物在 dist/
# VERSION=0.3.0 make package   # 可自定义版本号

# 2. 分发到目标主机
scp dist/aegis-mcp-0.3.0-linux-amd64.tar.gz root@<host>:/tmp/

# 3. 目标主机解压并一键安装
ssh root@<host>
tar -xzf /tmp/aegis-mcp-0.3.0-linux-amd64.tar.gz -C /tmp
cd /tmp/aegis-mcp-0.3.0-linux-amd64
sudo ./install.sh       # 检测非 root 会给出使用 sudo 的提示
```

`install.sh` 会：创建 `aegis` 系统用户/组、把二进制安装到 `/opt/aegis/`、配置放到 `/etc/aegis/`、
数据放到 `/var/lib/aegis/`、安装并 enable systemd 单元、执行 `systemctl daemon-reload`。脚本**幂等**，可重复执行。

它还会自动完成两项安全初始化（幂等，已存在则保留）：

- 生成 `/etc/aegis/aegis.env`，内含 `AEGIS_MASTER_KEY`（0600/0640，属主 root），systemd 单元通过 `EnvironmentFile` 加载；
- 把 `aegis-agent.yaml` 中的占位 Token 替换为 `openssl rand -hex 32` 生成的强口令，并写入 `/etc/aegis/agent.token`。

> **请务必备份 `/etc/aegis/aegis.env`**：主密钥丢失后，数据库中的 JWT Secret / 节点 Token / 上游凭据将无法解密。
> 登记 Agent 节点时，从 `/etc/aegis/agent.token` 读取 token 填入 Server 端。

常用运维命令：

```bash
systemctl status aegis-server
systemctl restart aegis-server
journalctl -u aegis-server -f
systemctl enable --now aegis-agent@node1    # 启动一个 Agent 节点实例
curl -s http://127.0.0.1:8080/api/health
```

可用环境变量覆盖：`AEGIS_INSTALL_DIR`、`AEGIS_CONFIG_DIR`、`AEGIS_DATA_DIR`、
`AEGIS_WEB_PORT`、`AEGIS_MCP_PORT`、`AEGIS_AGENT_PORT`、`AEGIS_ENABLE_SYSTEMD`、`AEGIS_START`、
`AEGIS_OVERWRITE_CONFIG`。详见 `deploy/install.sh` 顶部注释。

---

## 接入 MCP 网关

所有 AI Coding Agent 都连接同一个端点，凭 Agent Token 鉴权：

- Streamable HTTP：`http://<host>:9090/mcp`
- SSE：`http://<host>:9090/sse`（消息回调 `/message`）

创建 Agent Token 及 Cursor / Claude Code 的具体配置，见
[AI_AGENT_INTEGRATION.md](./AI_AGENT_INTEGRATION.md)。

## 相关文档

- AI 编码助手接入指南：[AI_AGENT_INTEGRATION.md](./AI_AGENT_INTEGRATION.md)
- 产品需求与愿景：`../requirements/PRODUCT_VISION_AND_PRD.md`
- 项目建设规划：`../plans/PROJECT_CONSTRUCTION_PLAN.md`
