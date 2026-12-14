#!/usr/bin/env bash
# ============================================================================
# AegisMCP 离线发布打包脚本
#
# 产物（默认输出到 dist/）：
#   dist/aegis-mcp-<version>-linux-amd64.tar.gz
#   dist/aegis-mcp-<version>-linux-arm64.tar.gz
#   dist/aegis-mcp-<version>-checksums.txt
#
# 包内结构：
#   aegis-mcp-<version>-linux-<arch>/
#   ├── aegis-server                 # 含内嵌前端静态资源的单二进制
#   ├── aegis-agent
#   ├── install.sh                   # 离线一键安装脚本
#   ├── VERSION
#   ├── config/
#   │   ├── aegis.yaml
#   │   └── aegis-agent.yaml
#   └── systemd/
#       ├── aegis-server.service
#       └── aegis-agent@.service
#
# 版本号优先级：环境变量 VERSION > git describe > 0.2.0
#   VERSION=0.3.0 ./deploy/package.sh
# ============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${DIST_DIR:-$ROOT_DIR/dist}"
ARCHES=("amd64" "arm64")

log_step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
log_info() { printf '    %s\n' "$*"; }
die()      { printf '\033[1;31m[ERROR] %s\033[0m\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# 1. 解析版本号
# ---------------------------------------------------------------------------
VERSION="${VERSION:-}"
if [ -z "$VERSION" ]; then
  VERSION="$(git -C "$ROOT_DIR" describe --tags --always --dirty 2>/dev/null || true)"
fi
VERSION="${VERSION:-0.2.0}"
VERSION="${VERSION#v}"   # v0.2.0 -> 0.2.0

log_step "AegisMCP 离线打包"
log_info "仓库目录 : $ROOT_DIR"
log_info "输出目录 : $DIST_DIR"
log_info "版本号   : $VERSION"
log_info "目标架构 : ${ARCHES[*]}"

# ---------------------------------------------------------------------------
# 2. 前置检查：前端产物（嵌入 aegis-server）
# ---------------------------------------------------------------------------
if [ ! -f "$ROOT_DIR/web/dist/index.html" ]; then
  log_step "未检测到 web/dist，先构建前端"
  command -v npm >/dev/null 2>&1 || die "未安装 npm，无法构建前端。请先安装 Node.js 后重试。"
  (
    cd "$ROOT_DIR/web"
    if [ -f package-lock.json ]; then
      npm ci
    else
      npm install
    fi
    npm run build
  )
else
  log_info "已存在 web/dist，跳过前端构建（如需更新请先执行 make build-web）"
fi

# ---------------------------------------------------------------------------
# 3. 交叉编译 linux/amd64 + linux/arm64（纯静态，CGO_ENABLED=0）
# ---------------------------------------------------------------------------
STAGE_ROOT="$DIST_DIR/.stage"
rm -rf "$STAGE_ROOT"
mkdir -p "$DIST_DIR" "$STAGE_ROOT"
cleanup() { rm -rf "$STAGE_ROOT"; }
trap cleanup EXIT

build_bin() {
  local arch="$1" out="$2" pkg="$3"
  log_info "- $pkg -> linux/$arch"
  (
    cd "$ROOT_DIR"
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
      go build -trimpath -ldflags "-s -w -X aegis-mcp/internal/version.Version=$VERSION" -o "$out" "$pkg"
  )
}

for arch in "${ARCHES[@]}"; do
  log_step "构建 linux/$arch"
  pkg_name="aegis-mcp-${VERSION}-linux-${arch}"
  stage_dir="$STAGE_ROOT/$pkg_name"
  mkdir -p "$stage_dir/config" "$stage_dir/systemd"

  build_bin "$arch" "$stage_dir/aegis-server" "./cmd/server"
  build_bin "$arch" "$stage_dir/aegis-agent"  "./cmd/agent"

  # 配置模板与 systemd 单元
  install -m 0644 "$ROOT_DIR/deploy/aegis.yaml"       "$stage_dir/config/aegis.yaml"
  install -m 0644 "$ROOT_DIR/deploy/aegis-agent.yaml" "$stage_dir/config/aegis-agent.yaml"
  install -m 0644 "$ROOT_DIR/deploy/systemd/aegis-server.service"  "$stage_dir/systemd/aegis-server.service"
  install -m 0644 "$ROOT_DIR/deploy/systemd/aegis-agent@.service"  "$stage_dir/systemd/aegis-agent@.service"

  # 安装脚本（包内位于根目录）
  install -m 0755 "$ROOT_DIR/deploy/install.sh" "$stage_dir/install.sh"
  printf '%s\n' "$VERSION" > "$stage_dir/VERSION"

  tar -C "$STAGE_ROOT" -czf "$DIST_DIR/$pkg_name.tar.gz" "$pkg_name"
  log_info "已生成: $DIST_DIR/$pkg_name.tar.gz"
done

# ---------------------------------------------------------------------------
# 4. 生成 SHA256 校验文件（兼容 Linux sha256sum 与 macOS shasum）
# ---------------------------------------------------------------------------
sha256_of() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    ( cd "$(dirname "$file")" && sha256sum "$(basename "$file")" )
  else
    ( cd "$(dirname "$file")" && shasum -a 256 "$(basename "$file")" )
  fi
}

CHECKSUM_FILE="$DIST_DIR/aegis-mcp-${VERSION}-checksums.txt"
: > "$CHECKSUM_FILE"
for arch in "${ARCHES[@]}"; do
  sha256_of "$DIST_DIR/aegis-mcp-${VERSION}-linux-${arch}.tar.gz" >> "$CHECKSUM_FILE"
done
log_step "已生成校验文件: $CHECKSUM_FILE"

# 同时产出标准命名的 SHA256SUMS（GitHub Release 附件与通用 `sha256sum -c` 约定）
cp "$CHECKSUM_FILE" "$DIST_DIR/SHA256SUMS"
log_info "已生成: $DIST_DIR/SHA256SUMS"

# ---------------------------------------------------------------------------
# 5. 结果汇总
# ---------------------------------------------------------------------------
log_step "打包完成"
for arch in "${ARCHES[@]}"; do
  f="$DIST_DIR/aegis-mcp-${VERSION}-linux-${arch}.tar.gz"
  log_info "$(basename "$f")  $(du -h "$f" | cut -f1)"
done
cat <<EOF

分发与安装：
  scp dist/aegis-mcp-${VERSION}-linux-amd64.tar.gz root@<host>:/tmp/
  ssh root@<host> 'tar -xzf /tmp/aegis-mcp-${VERSION}-linux-amd64.tar.gz -C /tmp && cd /tmp/aegis-mcp-${VERSION}-linux-amd64 && ./install.sh'

EOF
