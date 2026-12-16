BINARY      := relay-legado
BUILD_DIR   := bin
PKG         := ./cmd/relay
MODULE      := github.com/jackma15115/relay-legado
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS     := -s -w -X $(MODULE)/internal/api.Version=$(VERSION)

.PHONY: help build build-linux build-linux-arm64 build-windows build-darwin-arm64 run test vet fmt tidy docker clean

help:
	@echo "relay-legado (Go) 常用目标："
	@echo "  make build              编译当前平台静态二进制到 $(BUILD_DIR)/$(BINARY)"
	@echo "  make build-linux        交叉编译 Linux amd64 静态二进制"
	@echo "  make build-linux-arm64  交叉编译 Linux arm64 静态二进制"
	@echo "  make build-windows      交叉编译 Windows amd64 静态二进制"
	@echo "  make build-darwin-arm64 交叉编译 macOS Apple Silicon 静态二进制"
	@echo "  make test               运行全量单元测试与黑盒集成测试（带 -race）"
	@echo "  make vet                运行 go vet 静态检查"
	@echo "  make fmt                检查代码格式化"
	@echo "  make tidy               整理 go.mod / go.sum"
	@echo "  make docker             本地构建 Docker 镜像 relay-legado:local"
	@echo "  make clean              清理构建产物"

build:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY) $(PKG)

build-linux:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY)-linux-amd64 $(PKG)

build-linux-arm64:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY)-linux-arm64 $(PKG)

build-windows:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY)-windows-amd64.exe $(PKG)

build-darwin-arm64:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY)-darwin-arm64 $(PKG)

run:
	go run $(PKG)

test:
	go test -race -v -count=1 ./...

vet:
	go vet ./...

fmt:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "Unformatted files:"; echo "$$out"; exit 1; fi

tidy:
	go mod tidy

docker:
	docker build -f deploy/Dockerfile --build-arg VERSION=$(VERSION) -t relay-legado:local .

clean:
	rm -rf $(BUILD_DIR)
