SWIFTPM_DIR = VPSManager.xcodeproj/project.xcworkspace/xcshareddata/swiftpm

# Versions come from the committed Package.resolved; builds never pick up newer dependencies silently.
XCODEBUILD = xcodebuild -project VPSManager.xcodeproj -scheme VPSManager \
	-destination 'platform=macOS,arch=arm64' -derivedDataPath build \
	-skipPackagePluginValidation -skipMacroValidation \
	-onlyUsePackageVersionsFromResolvedFile

.PHONY: project build test run clean resolve notices server server-test

GO ?= go
SERVER_BIN = ServerBinaries
# Версия rulesd = версия репозитория: сервер и приложение всегда из одного коммита.
RULESD_VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# rulesd для серверов (linux/amd64 и linux/arm64) — кладётся в бандл приложения как ресурс.
# Приложение читает ServerBinaries/manifest.json: версию, api и sha256 каждого файла.
server:
	@command -v $(GO) >/dev/null || { echo "Нужен Go для сборки серверной части: brew install go"; exit 1; }
	rm -rf $(SERVER_BIN) && mkdir -p $(SERVER_BIN)
	cd server && for arch in amd64 arm64; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath \
			-ldflags "-s -w -X main.version=$(RULESD_VERSION)" \
			-o ../$(SERVER_BIN)/rulesd_linux_$$arch ./cmd/rulesd || exit 1; \
	done
	python3 scripts/server_manifest.py $(SERVER_BIN) "$(RULESD_VERSION)"

server-test:
	cd server && $(GO) vet ./... && $(GO) test -count=1 ./...

# The Xcode project is generated, so restore the committed Package.resolved into it.
project: server
	xcodegen generate
	mkdir -p $(SWIFTPM_DIR)
	cp Package.resolved $(SWIFTPM_DIR)/Package.resolved

build: project
	$(XCODEBUILD) build

test: project
	$(XCODEBUILD) test

run: build
	open build/Build/Products/Debug/VPSManager.app

# Update dependencies deliberately: re-resolve, then review and commit the Package.resolved diff.
resolve:
	xcodegen generate
	mkdir -p $(SWIFTPM_DIR)
	rm -f $(SWIFTPM_DIR)/Package.resolved
	xcodebuild -project VPSManager.xcodeproj -scheme VPSManager -resolvePackageDependencies -skipPackagePluginValidation -skipMacroValidation
	cp $(SWIFTPM_DIR)/Package.resolved Package.resolved

# Regenerates THIRD_PARTY_NOTICES.md after dependency changes (needs resolved checkouts in build/).
notices: resolve
	xcodebuild -project VPSManager.xcodeproj -scheme VPSManager -derivedDataPath build -resolvePackageDependencies -skipPackagePluginValidation -skipMacroValidation
	python3 scripts/generate_notices.py

clean:
	rm -rf build VPSManager.xcodeproj $(SERVER_BIN)
