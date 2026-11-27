NAME := Feather
SCHEME := Feather
PLATFORMS := iphoneos maccatalyst

TMP := $(TMPDIR)/$(NAME)
CERT_JSON_URL := https://backloop.dev/pack.json

.PHONY: all clean deps idevice $(PLATFORMS)

all: $(PLATFORMS)

clean:
	rm -rf $(TMP)
	rm -rf packages
	rm -rf Payload

deps:
	rm -rf deps || true
	mkdir -p deps

	curl -fsSL "$(CERT_JSON_URL)" -o cert.json
	jq -r '.cert' cert.json > deps/server.crt
	jq -r '.key1, .key2' cert.json > deps/server.pem
	jq -r '.info.domains.commonName' cert.json > deps/commonName.txt


# IDeviceKitten's IDevice.xcframework, built from its idevice submodule: Swift Package
# Manager reads it before Xcode builds anything, so it is built first
idevice:
	IDeviceKitten/build-xcframework.sh

$(PLATFORMS): deps idevice
	rm -rf _build

	@if [ "$@" = "iphoneos" ]; then \
		DEST="generic/platform=iOS"; \
	else \
		DEST="generic/platform=macOS,variant=Mac Catalyst"; \
	fi; \
	xcodebuild \
		-project Feather.xcodeproj \
		-scheme $(SCHEME) \
		-configuration Release \
		-destination "$$DEST" \
		-derivedDataPath $(TMP)/$@ \
		-skipPackagePluginValidation \
		CODE_SIGNING_ALLOWED=NO \
		ALWAYS_EMBED_SWIFT_STANDARD_LIBRARIES=NO

	mkdir -p _build/Payload
	cp -R _build/Applications/*.app _build/Payload/Feather.app
	chmod -R 0755 _build/Payload/Feather.app
	# The server's certificate goes with the app's resources, before the signature that seals
	# them: a Mac Catalyst app's are in Contents/Resources (its bundle root takes no files).
	@if [ "$@" = "iphoneos" ]; then \
		cp deps/* _build/Payload/Feather.app/ || true; \
	else \
		cp deps/* _build/Payload/Feather.app/Contents/Resources/ || true; \
	fi
	# CODE_SIGNING_ALLOWED=NO leaves the embedded Plume library and the loopback tunnel
	# extension unsigned: sign them before the app, whose signature then seals them (an
	# unsigned dylib does not load on Mac Catalyst).
	find _build/Payload/Feather.app \( -name "libplume_bridge.dylib" -o -name "*.appex" \) -exec codesign --force --sign - --timestamp=none {} \;
	codesign --force --sign - --timestamp=none _build/Payload/Feather.app

	mkdir -p packages

	@if [ "$@" = "iphoneos" ]; then \
		ditto -c -k --sequesterRsrc --keepParent _build/Payload "packages/Feather.ipa"; \
	else \
		ditto -c -k --sequesterRsrc --keepParent _build/Payload/Feather.app "packages/Feather_Catalyst.zip"; \
	fi
