# syntax=docker/dockerfile:1
#
# AegisMCP 多阶段镜像构建
#   1) node 阶段构建 Vue 3 前端，产出 web/dist
#   2) golang 阶段将 web/dist 通过 //go:embed 打进 aegis-server 单二进制
#   3) alpine 精简运行镜像，非 root 运行，数据目录挂载于 /var/lib/aegis
#
# 构建：docker build -t aegis-mcp:latest .
# 运行：docker run -d -p 8080:8080 -p 9090:9090 -v aegis-data:/var/lib/aegis aegis-mcp:latest
#       （或直接使用 docker-compose.yml）

# ---------------------------------------------------------------------------
# 阶段一：构建前端（web/dist）
# ---------------------------------------------------------------------------
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# ---------------------------------------------------------------------------
# 阶段二：构建 Go 二进制（含内嵌前端）
# ---------------------------------------------------------------------------
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# 使用前端阶段产物，满足 web/embed.go 的 //go:embed all:dist
COPY --from=web /src/web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /out/aegis-server ./cmd/server \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /out/aegis-agent ./cmd/agent

# ---------------------------------------------------------------------------
# 阶段三：精简运行镜像
# ---------------------------------------------------------------------------
FROM alpine:3.20

# ca-certificates 供 MCP/HTTPS 出站调用，tzdata 用于日志时间
RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -S aegis \
 && adduser -S -G aegis -h /var/lib/aegis aegis \
 && mkdir -p /var/lib/aegis

WORKDIR /var/lib/aegis

# 二进制与默认配置（配置可经 compose 挂载覆盖）
COPY --from=build /out/aegis-server /opt/aegis/aegis-server
COPY --from=build /out/aegis-agent  /opt/aegis/aegis-agent
COPY deploy/aegis.yaml      /etc/aegis/aegis.yaml
COPY deploy/aegis-agent.yaml /etc/aegis/aegis-agent.yaml

RUN chown -R aegis:aegis /var/lib/aegis /etc/aegis

USER aegis
ENV GIN_MODE=release \
    TZ=Asia/Shanghai

# 8080: Web 控制台 + REST API；9090: 统一 MCP 网关（/mcp、/sse、/message）
EXPOSE 8080 9090

# 数据卷：SQLite 数据库、构建产物、agent 运行状态均落在此处，务必持久化
VOLUME ["/var/lib/aegis"]

# 默认运行 aegis-server；如需在该镜像中运行 agent，可覆盖 entrypoint 与 command
ENTRYPOINT ["/opt/aegis/aegis-server", "-config", "/etc/aegis/aegis.yaml"]
