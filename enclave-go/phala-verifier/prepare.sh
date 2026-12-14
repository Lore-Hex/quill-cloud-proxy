#!/bin/sh
set -eu
src=private-ai-gateway-86dbcbba4dde08dffdbc6a250ca2de74a5e4e175
expected=21d227bef4d9447fc9b0508d7d3c88c8c09008a06494570492f4a2a82dfac94c
if command -v sha256sum >/dev/null; then
    actual=$(sha256sum "$1")
else
    actual=$(shasum -a 256 "$1")
fi
test "${actual%% *}" = "$expected"
mkdir .vendor-sdk
tar -xzf "$1" -C .vendor-sdk --strip-components=1 "$src/crates/aci-protocol" "$src/crates/aci-verify" "$src/LICENSE"
