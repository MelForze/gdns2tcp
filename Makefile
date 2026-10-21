.PHONY: all build clients servers cover cover-check clean test .FORCE .clients-dir .servers-dir

BUILD_DIR  := clients
SERVER_DIR := servers
CLIENT_PKG := ./cmd/gdns2tcp-client
SERVER_PKG := ./cmd/gdns2tcp
PROXY_PKG  := ./cmd/gdns2tcp-client-proxy


# Per-architecture binaries depend on .FORCE so the recipe always fires;
# `go build` itself caches incrementally and is fast on no-op rebuilds. This
# avoids the macOS/APFS quirk where mtime comparison occasionally misses
# recently-edited source files.
.FORCE:

all: build

build: | .clients-dir .servers-dir
	go build -o $(SERVER_DIR)/gdns2tcp $(SERVER_PKG)
	go build -o $(BUILD_DIR)/gdns2tcp-client $(CLIENT_PKG)
	go build -o $(BUILD_DIR)/gdns2tcp-client-proxy $(PROXY_PKG)
	chmod +x $(SERVER_DIR)/gdns2tcp $(BUILD_DIR)/gdns2tcp-client $(BUILD_DIR)/gdns2tcp-client-proxy

.clients-dir:
	mkdir -p $(BUILD_DIR)

.servers-dir:
	mkdir -p $(SERVER_DIR)

clients: \
	$(BUILD_DIR)/gdns2tcp-client-linux-amd64 \
	$(BUILD_DIR)/gdns2tcp-client-linux-arm64 \
	$(BUILD_DIR)/gdns2tcp-client-darwin-amd64 \
	$(BUILD_DIR)/gdns2tcp-client-darwin-arm64 \
	$(BUILD_DIR)/gdns2tcp-client-windows-amd64.exe \
	$(BUILD_DIR)/gdns2tcp-client-windows-arm64.exe \
	$(BUILD_DIR)/gdns2tcp-client.ps1 \
	$(BUILD_DIR)/gdns2tcp-client-proxy-linux-amd64 \
	$(BUILD_DIR)/gdns2tcp-client-proxy-linux-arm64 \
	$(BUILD_DIR)/gdns2tcp-client-proxy-darwin-amd64 \
	$(BUILD_DIR)/gdns2tcp-client-proxy-darwin-arm64 \
	$(BUILD_DIR)/gdns2tcp-client-proxy-windows-amd64.exe \
	$(BUILD_DIR)/gdns2tcp-client-proxy-windows-arm64.exe

servers: \
	$(SERVER_DIR)/gdns2tcp-server-linux-amd64 \
	$(SERVER_DIR)/gdns2tcp-server-linux-arm64 \
	$(SERVER_DIR)/gdns2tcp-server-darwin-amd64 \
	$(SERVER_DIR)/gdns2tcp-server-darwin-arm64

$(SERVER_DIR)/gdns2tcp-server-linux-amd64: .FORCE | .servers-dir
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $@ $(SERVER_PKG)
	chmod +x $@

$(SERVER_DIR)/gdns2tcp-server-linux-arm64: .FORCE | .servers-dir
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $@ $(SERVER_PKG)
	chmod +x $@

$(SERVER_DIR)/gdns2tcp-server-darwin-amd64: .FORCE | .servers-dir
	GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $@ $(SERVER_PKG)
	chmod +x $@

$(SERVER_DIR)/gdns2tcp-server-darwin-arm64: .FORCE | .servers-dir
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $@ $(SERVER_PKG)
	chmod +x $@

$(BUILD_DIR)/gdns2tcp-client-linux-amd64: .FORCE | .clients-dir
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $@ $(CLIENT_PKG)
	chmod +x $@

$(BUILD_DIR)/gdns2tcp-client-linux-arm64: .FORCE | .clients-dir
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $@ $(CLIENT_PKG)
	chmod +x $@

$(BUILD_DIR)/gdns2tcp-client-darwin-amd64: .FORCE | .clients-dir
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $@ $(CLIENT_PKG)
	chmod +x $@

$(BUILD_DIR)/gdns2tcp-client-darwin-arm64: .FORCE | .clients-dir
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $@ $(CLIENT_PKG)
	chmod +x $@

$(BUILD_DIR)/gdns2tcp-client-windows-amd64.exe: .FORCE | .clients-dir
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $@ $(CLIENT_PKG)
	chmod +x $@

$(BUILD_DIR)/gdns2tcp-client-windows-arm64.exe: .FORCE | .clients-dir
	GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $@ $(CLIENT_PKG)
	chmod +x $@

$(BUILD_DIR)/gdns2tcp-client.ps1: scripts/gdns2tcp-client.ps1 .FORCE | .clients-dir
	cp $< $@
	chmod +x $@

$(BUILD_DIR)/gdns2tcp-client-proxy-linux-amd64: .FORCE | .clients-dir
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $@ $(PROXY_PKG)
	chmod +x $@

$(BUILD_DIR)/gdns2tcp-client-proxy-linux-arm64: .FORCE | .clients-dir
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $@ $(PROXY_PKG)
	chmod +x $@

$(BUILD_DIR)/gdns2tcp-client-proxy-darwin-amd64: .FORCE | .clients-dir
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $@ $(PROXY_PKG)
	chmod +x $@

$(BUILD_DIR)/gdns2tcp-client-proxy-darwin-arm64: .FORCE | .clients-dir
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $@ $(PROXY_PKG)
	chmod +x $@

$(BUILD_DIR)/gdns2tcp-client-proxy-windows-amd64.exe: .FORCE | .clients-dir
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $@ $(PROXY_PKG)
	chmod +x $@

$(BUILD_DIR)/gdns2tcp-client-proxy-windows-arm64.exe: .FORCE | .clients-dir
	GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $@ $(PROXY_PKG)
	chmod +x $@

test:
	go test -race ./...

cover:
	go test -coverprofile=cover.out -covermode=atomic -coverpkg=./... ./...
	go tool cover -func=cover.out

cover-check:
	go test -coverprofile=cover.out -covermode=atomic -coverpkg=./... ./...
	@pct=$$(go tool cover -func=cover.out | awk '/^total:/{gsub(/%/,"",$$3); printf "%.1f", $$3}'); \
	echo "Total test coverage: $${pct}%"; \
	awk -v p="$${pct}" 'BEGIN { if (p+0 < 85.0) { print "FAIL: coverage " p "% is below 85.0% threshold"; exit 1 } }'

clean:
	rm -f \
		gdns2tcp gdns2tcp-client gdns2tcp-client-proxy \
		$(BUILD_DIR)/gdns2tcp-client.ps1 \
		$(BUILD_DIR)/gdns2tcp-client-linux-amd64 \
		$(BUILD_DIR)/gdns2tcp-client-linux-arm64 \
		$(BUILD_DIR)/gdns2tcp-client-darwin-amd64 \
		$(BUILD_DIR)/gdns2tcp-client-darwin-arm64 \
		$(BUILD_DIR)/gdns2tcp-client-windows-amd64.exe \
		$(BUILD_DIR)/gdns2tcp-client-windows-arm64.exe \
		$(BUILD_DIR)/gdns2tcp-client-proxy-linux-amd64 \
		$(BUILD_DIR)/gdns2tcp-client-proxy-linux-arm64 \
		$(BUILD_DIR)/gdns2tcp-client-proxy-darwin-amd64 \
		$(BUILD_DIR)/gdns2tcp-client-proxy-darwin-arm64 \
		$(BUILD_DIR)/gdns2tcp-client-proxy-windows-amd64.exe \
		$(BUILD_DIR)/gdns2tcp-client-proxy-windows-arm64.exe \
		$(SERVER_DIR)/gdns2tcp-server-linux-amd64 \
		$(SERVER_DIR)/gdns2tcp-server-linux-arm64 \
		$(SERVER_DIR)/gdns2tcp-server-darwin-amd64 \
		$(SERVER_DIR)/gdns2tcp-server-darwin-arm64
