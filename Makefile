.PHONY: all build build-server build-agent build-linux build-web test vet clean package dist

BIN_DIR := bin
VERSION ?= dev
LDFLAGS := -X aegis-mcp/internal/version.Version=$(VERSION)

all: build-web build

build-web:
	cd web && npm install && npm run build

build: build-server build-agent

build-server:
	mkdir -p $(BIN_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/aegis-server ./cmd/server

build-agent:
	mkdir -p $(BIN_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/aegis-agent ./cmd/agent

build-linux:
	mkdir -p $(BIN_DIR)
	GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/aegis-server-linux-amd64 ./cmd/server
	GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/aegis-agent-linux-amd64 ./cmd/agent

test:
	go test -v ./...

vet:
	go vet ./...

# 离线发布包：构建前端后交叉编译 linux/amd64 + linux/arm64 并打包到 dist/
# 版本号可通过 VERSION 覆盖，例如：make package VERSION=0.3.0
package: build-web
	./deploy/package.sh

# 等价于 package，产物统一输出到 dist/
dist: package

clean:
	rm -rf $(BIN_DIR) web/dist dist
