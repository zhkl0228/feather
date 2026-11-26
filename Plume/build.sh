#!/bin/bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

rust_targets=()
case "${PLATFORM_NAME}" in
	iphoneos)
		rust_targets=("aarch64-apple-ios")
		;;
	iphonesimulator)
		[[ "${ARCHS}" == *arm64* ]] && rust_targets+=("aarch64-apple-ios-sim")
		[[ "${ARCHS}" == *x86_64* ]] && rust_targets+=("x86_64-apple-ios")
		;;
	macosx)
		if [[ "${IS_MACCATALYST:-NO}" != "YES" ]]; then
			echo "Plume is only available for iOS and Mac Catalyst." >&2
			exit 1
		fi
		[[ "${ARCHS}" == *arm64* ]] && rust_targets+=("aarch64-apple-ios-macabi")
		[[ "${ARCHS}" == *x86_64* ]] && rust_targets+=("x86_64-apple-ios-macabi")
		;;
	*) echo "Unsupported platform: ${PLATFORM_NAME}" >&2; exit 1 ;;
esac

if [[ ${#rust_targets[@]} -eq 0 ]]; then
	echo "Unsupported architectures: ${ARCHS}" >&2
	exit 1
fi

profile="debug"
cargo_arguments=(build --manifest-path "${PROJECT_DIR}/Plume/Cargo.toml")
if [[ "${CONFIGURATION}" == "Release" ]]; then
	profile="release"
	cargo_arguments+=(--release)
fi

# A fresh machine (or the release workflow's runner) has rustup but not these targets.
rustup target add "${rust_targets[@]}"

libraries=()
for rust_target in "${rust_targets[@]}"; do
	cargo "${cargo_arguments[@]}" --target "${rust_target}"
	libraries+=("${PROJECT_DIR}/Plume/target/${rust_target}/${profile}/libplume_bridge.dylib")
done

output_directory="${PROJECT_DIR}/Plume/Libraries/${PLATFORM_NAME}"
mkdir -p "${output_directory}"
output="${output_directory}/libplume_bridge.dylib"
if [[ ${#libraries[@]} -eq 1 ]]; then
	cp "${libraries[0]}" "${output}"
else
	lipo -create "${libraries[@]}" -output "${output}"
fi
install_name_tool -id "@rpath/libplume_bridge.dylib" "${output}"
