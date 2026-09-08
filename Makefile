# vk-ssl-auto-deploy-go Makefile

# 变量定义
BINARY_NAME=vk-ssl-auto-deploy
VERSION=$(shell sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' package.json | head -n 1)
BUILD_TIME=$(shell date -u '+%Y-%m-%d_%H:%M:%S')
LDFLAGS=-ldflags "-s -w -X main.Version=$(VERSION) -X main.BuildTime=$(BUILD_TIME)"

# Go 编译器
GO=go

# 默认目标
.PHONY: all
all: build

# 获取依赖
.PHONY: deps
deps:
	$(GO) mod tidy
	$(GO) mod download

# 本地构建
.PHONY: build
build: deps
	$(GO) build $(LDFLAGS) -o $(BINARY_NAME) ./cmd/server

# Linux AMD64
.PHONY: build-linux-amd64
build-linux-amd64: deps
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build $(LDFLAGS) -o $(BINARY_NAME)-linux-amd64 ./cmd/server

# Linux ARM64
.PHONY: build-linux-arm64
build-linux-arm64: deps
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build $(LDFLAGS) -o $(BINARY_NAME)-linux-arm64 ./cmd/server

# Linux ARM (树莓派等)
.PHONY: build-linux-arm
build-linux-arm: deps
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 $(GO) build $(LDFLAGS) -o $(BINARY_NAME)-linux-arm ./cmd/server

# Windows AMD64
.PHONY: build-windows
build-windows: deps
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build $(LDFLAGS) -o $(BINARY_NAME)-windows-amd64.exe ./cmd/server

# macOS AMD64
.PHONY: build-darwin-amd64
build-darwin-amd64: deps
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 $(GO) build $(LDFLAGS) -o $(BINARY_NAME)-darwin-amd64 ./cmd/server

# macOS ARM64 (Apple Silicon)
.PHONY: build-darwin-arm64
build-darwin-arm64: deps
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) build $(LDFLAGS) -o $(BINARY_NAME)-darwin-arm64 ./cmd/server

# 构建所有平台
.PHONY: build-all
build-all: build-linux-amd64 build-linux-arm64 build-linux-arm build-windows build-darwin-amd64 build-darwin-arm64

# 清理
.PHONY: clean
clean:
	rm -f $(BINARY_NAME)*
	rm -f *.exe

# 运行
.PHONY: run
run:
	$(GO) run ./cmd/server

# 测试
.PHONY: test
test:
	$(GO) test -v ./...

# 格式化代码
.PHONY: fmt
fmt:
	$(GO) fmt ./...

# 代码检查
.PHONY: vet
vet:
	$(GO) vet ./...

# 帮助
.PHONY: help
help:
	@echo "可用的 make 目标:"
	@echo "  make deps              - 获取依赖"
	@echo "  make build             - 本地构建"
	@echo "  make build-linux-amd64 - 构建 Linux AMD64 版本"
	@echo "  make build-linux-arm64 - 构建 Linux ARM64 版本"
	@echo "  make build-linux-arm   - 构建 Linux ARM 版本"
	@echo "  make build-windows     - 构建 Windows 版本"
	@echo "  make build-darwin-amd64- 构建 macOS AMD64 版本"
	@echo "  make build-darwin-arm64- 构建 macOS ARM64 版本"
	@echo "  make build-all         - 构建所有平台"
	@echo "  make clean             - 清理构建产物"
	@echo "  make run               - 本地运行"
	@echo "  make test              - 运行测试"
	@echo "  make fmt               - 格式化代码"
	@echo "  make vet               - 代码检查"
