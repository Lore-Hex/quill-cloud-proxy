#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
archive=$1
out=$2
network=${3:-direct}
case "$network" in
    direct|nitro) ;;
    *) echo "unknown verifier network" >&2; exit 1 ;;
esac
if command -v sha256sum >/dev/null; then
    checker=(sha256sum)
else
    checker=(shasum -a 256)
fi
test "$("${checker[@]}" "$archive" | cut -d' ' -f1)" = 8c59b550cfa5b18bf010faf0ac0aeb89873c2e6cf5128ee4000f2fa054c34256
src=$(mktemp -d)
trap 'rm -rf "$src"' EXIT
mkdir -p "$(dirname "$out")"
tar -xzf "$archive" --strip-components=1 -C "$src"
# Build a separate command in the pinned TEErminator module. Do not link its
# verifier graph into the main enclave or run the upstream forwarding proxy.
mkdir "$src/cmd/tr-attest"
cp "$root/main.go.txt" "$src/cmd/tr-attest/main.go"
cp "$root/$network.go.txt" "$src/cmd/tr-attest/network.go"
cp "$root/policy.go.txt" "$src/internal/verifier/tr_policy.go"
cp "$root/policy_test.go.txt" "$src/internal/verifier/tr_policy_test.go"
cp "$src/LICENSE" "$out.LICENSE"
cp "$root/ta-images.json" "$out.ta.json"
export CGO_ENABLED=0
(
    cd "$src"
    if [[ "$network" == nitro ]]; then
        cp "$root/nitro_test.go.txt" cmd/tr-attest/network_test.go
        go mod edit -require=github.com/mdlayher/vsock@v1.3.0 -require=github.com/mdlayher/socket@v0.6.0
        grep -E '^github.com/mdlayher/(vsock|socket) ' "$root/../../go.sum" >> go.sum
    fi
    GOOS=$(go env GOHOSTOS) GOARCH=$(go env GOHOSTARCH) go test -mod=readonly -run '^TestTR' ./internal/verifier ./cmd/tr-attest
)
out=$(cd "$(dirname "$out")" && pwd)/$(basename "$out")
cd "$src"
go build -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w' -o "$out" ./cmd/tr-attest
