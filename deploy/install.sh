#!/usr/bin/env bash
# ============================================================================
# AegisMCP 离线一键安装脚本（Linux）
#
# 适用产物：
#   1) deploy/package.sh 打出的 dist/aegis-mcp-<version>-linux-<arch>.tar.gz
#      解压后直接执行：sudo ./install.sh
#   2) 仓库内本地调试：先 make build，再执行 sudo deploy/install.sh
#
# 脚本幂等：可重复执行。已存在的配置文件默认保留（不会被覆盖）。
#
# 可通过环境变量覆盖（示例）：
#   sudo AEGIS_DATA_DIR=/opt/aegis/data ./install.sh
#   sudo AEGIS_WEB_PORT=80 AEGIS_MCP_PORT=9091 ./install.sh
#   sudo AEGIS_ENABLE_SYSTEMD=0 ./install.sh     # 只落盘，不安装 systemd 单元
#   sudo AEGIS_START=1 ./install.sh              # 安装后立即启动 aegis-server
#   sudo AEGIS_OVERWRITE_CONFIG=1 ./install.sh   # 强制用模板覆盖已有配置
# ============================================================================
set -euo pipefail

# ---------------------------------------------------------------------------
# 1. 参数（全部可通过环境变量覆盖）
# ---------------------------------------------------------------------------
INSTALL_DIR="${AEGIS_INSTALL_DIR:-/opt/aegis}"       # 二进制安装目录
CONFIG_DIR="${AEGIS_CONFIG_DIR:-/etc/aegis}"         # 配置目录
DATA_DIR="${AEGIS_DATA_DIR:-/var/lib/aegis}"         # 数据目录（SQLite、artifacts 等）
RUN_USER="${AEGIS_USER:-aegis}"                      # 运行用户
RUN_GROUP="${AEGIS_GROUP:-$RUN_USER}"                # 运行用户组

WEB_PORT="${AEGIS_WEB_PORT:-8080}"                   # Web 控制台/REST 端口
MCP_PORT="${AEGIS_MCP_PORT:-9090}"                   # MCP 网关端口
AGENT_PORT="${AEGIS_AGENT_PORT:-9100}"               # Agent 节点端口

ENABLE_SYSTEMD="${AEGIS_ENABLE_SYSTEMD:-1}"          # 1=安装并 enable systemd 单元
START_NOW="${AEGIS_START:-0}"                        # 1=安装完成后立即启动 server
INSTALL_SERVER="${AEGIS_INSTALL_SERVER:-1}"          # 1=安装 aegis-server
INSTALL_AGENT="${AEGIS_INSTALL_AGENT:-1}"            # 1=安装 aegis-agent
OVERWRITE_CONFIG="${AEGIS_OVERWRITE_CONFIG:-0}"      # 1=覆盖已有配置文件

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ---------------------------------------------------------------------------
# 2. 输出辅助与前置检查
# ---------------------------------------------------------------------------
log_step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
log_info() { printf '    %s\n' "$*"; }
log_warn() { printf '\033[1;33m[WARN] %s\033[0m\n' "$*"; }
die()      { printf '\033[1;31m[ERROR] %s\033[0m\n' "$*" >&2; exit 1; }

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  die "该脚本需要 root 权限来创建用户、写入 /opt、/etc、/var/lib 并安装 systemd 单元。请使用：sudo $0"
fi

# 兼容 GNU sed 与 BSD sed 的就地编辑写法
sed_inplace() {
  if sed --version >/dev/null 2>&1; then
    sed -i "$@"
  else
    sed -i '' "$@"
  fi
}

# 在候选路径中找到第一个存在的文件
find_file() {
  local p
  for p in "$@"; do
    if [ -f "$p" ]; then
      printf '%s\n' "$p"
      return 0
    fi
  done
  return 1
}

# 组装来源路径：兼容“打包产物根目录”与“仓库 deploy/ 目录”两种布局
SERVER_BIN=""
AGENT_BIN=""
SERVER_CONF=""
AGENT_CONF=""
UNIT_DIR=""

if [ "$INSTALL_SERVER" = "1" ]; then
  SERVER_BIN="$(find_file "$SRC_DIR/aegis-server" "$SRC_DIR/../bin/aegis-server" "$SRC_DIR/bin/aegis-server")" \
    || die "未找到 aegis-server 二进制，请先在仓库执行 make build，或使用官方打包产物。"
  SERVER_CONF="$(find_file "$SRC_DIR/config/aegis.yaml" "$SRC_DIR/aegis.yaml")" \
    || die "未找到 aegis.yaml 配置模板。"
fi

if [ "$INSTALL_AGENT" = "1" ]; then
  AGENT_BIN="$(find_file "$SRC_DIR/aegis-agent" "$SRC_DIR/../bin/aegis-agent" "$SRC_DIR/bin/aegis-agent")" \
    || die "未找到 aegis-agent 二进制，请先在仓库执行 make build，或使用官方打包产物。"
  AGENT_CONF="$(find_file "$SRC_DIR/config/aegis-agent.yaml" "$SRC_DIR/aegis-agent.yaml")" \
    || die "未找到 aegis-agent.yaml 配置模板。"
fi

if [ -d "$SRC_DIR/systemd" ]; then
  UNIT_DIR="$SRC_DIR/systemd"
elif [ -d "$SRC_DIR/../deploy/systemd" ]; then
  UNIT_DIR="$SRC_DIR/../deploy/systemd"
else
  UNIT_DIR=""
fi

log_step "AegisMCP 离线安装开始"
log_info "源码目录      : $SRC_DIR"
log_info "安装目录      : $INSTALL_DIR"
log_info "配置目录      : $CONFIG_DIR"
log_info "数据目录      : $DATA_DIR"
log_info "运行用户/组   : $RUN_USER:$RUN_GROUP"
log_info "监听端口      : web=$WEB_PORT mcp=$MCP_PORT agent=$AGENT_PORT"
log_info "安装组件      : server=$INSTALL_SERVER agent=$INSTALL_AGENT"
log_info "systemd 单元  : $ENABLE_SYSTEMD（1=安装并 enable）"

# ---------------------------------------------------------------------------
# 3. 创建系统用户 / 用户组（幂等）
# ---------------------------------------------------------------------------
log_step "创建运行用户与目录"
if ! getent group "$RUN_GROUP" >/dev/null 2>&1; then
  groupadd --system "$RUN_GROUP"
  log_info "已创建用户组: $RUN_GROUP"
else
  log_info "用户组已存在，跳过: $RUN_GROUP"
fi

if ! id -u "$RUN_USER" >/dev/null 2>&1; then
  useradd --system --gid "$RUN_GROUP" --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$RUN_USER"
  log_info "已创建系统用户: $RUN_USER"
else
  log_info "用户已存在，跳过: $RUN_USER"
fi

mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$DATA_DIR"
# /etc/aegis 需允许 agent 写入 agent.state.json 与 artifacts/
chown "$RUN_USER:$RUN_GROUP" "$CONFIG_DIR" "$DATA_DIR"
chmod 0750 "$CONFIG_DIR" "$DATA_DIR"

# ---------------------------------------------------------------------------
# 4. 安装二进制
# ---------------------------------------------------------------------------
log_step "安装二进制到 $INSTALL_DIR"
if [ "$INSTALL_SERVER" = "1" ]; then
  install -m 0755 -o root -g root "$SERVER_BIN" "$INSTALL_DIR/aegis-server"
  log_info "已安装: $INSTALL_DIR/aegis-server"
fi
if [ "$INSTALL_AGENT" = "1" ]; then
  install -m 0755 -o root -g root "$AGENT_BIN" "$INSTALL_DIR/aegis-agent"
  log_info "已安装: $INSTALL_DIR/aegis-agent"
fi

# ---------------------------------------------------------------------------
# 5. 安装配置模板（默认保留已有配置，避免覆盖生产密钥）
# ---------------------------------------------------------------------------
install_config() {
  local src="$1" dest="$2"
  if [ -f "$dest" ] && [ "$OVERWRITE_CONFIG" != "1" ]; then
    log_warn "配置已存在，保留原文件: $dest（如需覆盖请设置 AEGIS_OVERWRITE_CONFIG=1）"
    return 1
  fi
  install -m 0640 -o root -g "$RUN_GROUP" "$src" "$dest"
  log_info "已写入配置: $dest"
  return 0
}

log_step "安装配置文件到 $CONFIG_DIR"
if [ "$INSTALL_SERVER" = "1" ]; then
  if install_config "$SERVER_CONF" "$CONFIG_DIR/aegis.yaml"; then
    # 首次写入时按参数改写端口与数据路径
    sed_inplace -E "s|^  web_port:.*|  web_port: ${WEB_PORT}|" "$CONFIG_DIR/aegis.yaml"
    sed_inplace -E "s|^  mcp_port:.*|  mcp_port: ${MCP_PORT}|" "$CONFIG_DIR/aegis.yaml"
    sed_inplace "s|/var/lib/aegis|${DATA_DIR}|g" "$CONFIG_DIR/aegis.yaml"
    log_info "已应用端口/数据目录覆盖: web=$WEB_PORT mcp=$MCP_PORT data=$DATA_DIR"
  fi
fi
if [ "$INSTALL_AGENT" = "1" ]; then
  if install_config "$AGENT_CONF" "$CONFIG_DIR/aegis-agent.yaml"; then
    sed_inplace -E "s|^  port:.*|  port: ${AGENT_PORT}|" "$CONFIG_DIR/aegis-agent.yaml"
    log_info "已应用 Agent 端口覆盖: $AGENT_PORT"
  fi
fi

# ---------------------------------------------------------------------------
# 5.1 生成外部主密钥与 Agent 令牌（幂等；占位值会导致进程拒绝启动）
# ---------------------------------------------------------------------------
ENV_FILE="$CONFIG_DIR/aegis.env"
if [ "$INSTALL_SERVER" = "1" ]; then
  if [ ! -f "$ENV_FILE" ]; then
    umask 077
    printf 'AEGIS_MASTER_KEY=%s\n' "$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" > "$ENV_FILE"
    chown root:"$RUN_GROUP" "$ENV_FILE"
    chmod 0640 "$ENV_FILE"
    log_info "已生成外部主密钥: $ENV_FILE（请务必备份，丢失后已加密数据无法解密）"
  else
    log_info "主密钥已存在，保留: $ENV_FILE"
  fi
fi

if [ "$INSTALL_AGENT" = "1" ]; then
  AGENT_TOKEN_FILE="$CONFIG_DIR/agent.token"
  if grep -q 'REPLACE_WITH_STRONG_RANDOM_TOKEN\|change-me-strong-agent-token' "$CONFIG_DIR/aegis-agent.yaml" 2>/dev/null; then
    NEW_TOKEN="$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    sed_inplace "s|REPLACE_WITH_STRONG_RANDOM_TOKEN|${NEW_TOKEN}|" "$CONFIG_DIR/aegis-agent.yaml"
    sed_inplace "s|change-me-strong-agent-token|${NEW_TOKEN}|" "$CONFIG_DIR/aegis-agent.yaml"
    umask 077
    printf '%s\n' "$NEW_TOKEN" > "$AGENT_TOKEN_FILE"
    chown root:"$RUN_GROUP" "$AGENT_TOKEN_FILE"
    chmod 0640 "$AGENT_TOKEN_FILE"
    log_info "已生成 Agent 节点令牌（请在 Server 端 Ops & Deploy -> Nodes 登记同一 token）"
    log_info "令牌文件: $AGENT_TOKEN_FILE"
  fi
fi

# ---------------------------------------------------------------------------
# 6. 安装 systemd 单元
# ---------------------------------------------------------------------------
SYSTEMD_DIR="${AEGIS_SYSTEMD_DIR:-/etc/systemd/system}"
HAS_SYSTEMCTL=0
if command -v systemctl >/dev/null 2>&1; then
  HAS_SYSTEMCTL=1
fi

if [ "$ENABLE_SYSTEMD" = "1" ]; then
  log_step "安装 systemd 单元到 $SYSTEMD_DIR"
  if [ ! -d "$UNIT_DIR" ]; then
    log_warn "未找到 systemd 单元目录（$UNIT_DIR），跳过单元安装。"
  else
    if [ "$INSTALL_SERVER" = "1" ] && [ -f "$UNIT_DIR/aegis-server.service" ]; then
      install -m 0644 "$UNIT_DIR/aegis-server.service" "$SYSTEMD_DIR/aegis-server.service"
      log_info "已安装: $SYSTEMD_DIR/aegis-server.service"
    fi
    if [ "$INSTALL_AGENT" = "1" ] && [ -f "$UNIT_DIR/aegis-agent@.service" ]; then
      install -m 0644 "$UNIT_DIR/aegis-agent@.service" "$SYSTEMD_DIR/aegis-agent@.service"
      log_info "已安装: $SYSTEMD_DIR/aegis-agent@.service（模板单元，需实例化）"
    fi

    if [ "$HAS_SYSTEMCTL" = "1" ]; then
      systemctl daemon-reload
      log_info "已执行 systemctl daemon-reload"
      if [ "$INSTALL_SERVER" = "1" ]; then
        systemctl enable aegis-server.service >/dev/null 2>&1 || log_warn "enable aegis-server 失败，请手动执行 systemctl enable aegis-server"
        log_info "已设置开机自启: aegis-server.service"
      fi
      if [ "$START_NOW" = "1" ] && [ "$INSTALL_SERVER" = "1" ]; then
        systemctl restart aegis-server.service
        log_info "已启动: aegis-server.service"
      fi
    else
      log_warn "未检测到 systemctl，已跳过 daemon-reload/enable。"
    fi
  fi
else
  log_warn "AEGIS_ENABLE_SYSTEMD=0，已跳过 systemd 单元安装。"
fi

# ---------------------------------------------------------------------------
# 7. 完成提示
# ---------------------------------------------------------------------------
log_step "安装完成"
log_info "二进制目录 : $INSTALL_DIR"
log_info "配置目录   : $CONFIG_DIR"
log_info "数据目录   : $DATA_DIR"
log_info "Web 控制台 : http://<host>:${WEB_PORT}"
log_info "MCP 网关   : http://<host>:${MCP_PORT}/mcp（SSE: /sse）"
log_info "首次启动会在日志中打印 admin 初始密码（首次登录后强制修改）"

cat <<EOF

后续常用命令：
  # 查看服务状态 / 实时日志
  systemctl status aegis-server
  journalctl -u aegis-server -f

  # 启动 / 停止 / 重启 Server
  systemctl start   aegis-server
  systemctl restart aegis-server
  systemctl stop    aegis-server

  # 启动一个 Agent 节点实例（节点名可自定义）
  systemctl enable --now aegis-agent@node1
  journalctl -u aegis-agent@node1 -f

  # 健康检查
  curl -s http://127.0.0.1:${WEB_PORT}/api/health

未启用 systemd 时可手动前台运行：
  sudo -u ${RUN_USER} ${INSTALL_DIR}/aegis-server -config ${CONFIG_DIR}/aegis.yaml
  sudo -u ${RUN_USER} ${INSTALL_DIR}/aegis-agent  -config ${CONFIG_DIR}/aegis-agent.yaml

卸载提示（请确认后手动执行）：
  systemctl disable --now aegis-server aegis-agent@node1 || true
  rm -f ${SYSTEMD_DIR}/aegis-server.service ${SYSTEMD_DIR}/aegis-agent@.service
  systemctl daemon-reload
  rm -rf ${INSTALL_DIR} ${CONFIG_DIR}
  # 数据目录 ${DATA_DIR} 默认保留；确认无需回滚后再执行 rm -rf ${DATA_DIR}
  # 如需移除账户：userdel ${RUN_USER} && groupdel ${RUN_GROUP}

EOF
