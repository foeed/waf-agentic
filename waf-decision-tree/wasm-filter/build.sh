#!/usr/bin/env bash
set -euo pipefail
docker run --rm -v "$(pwd)":/work -w /work golang:1.21 /usr/local/go/bin/go mod download
docker run --rm -v "$(pwd)":/work -w /work golang:1.21 /usr/local/go/bin/go mod tidy
docker run --rm -v "$(pwd)":/work -w /work tinygo/tinygo:0.30.0 \
  tinygo build -o decision_tree.wasm -scheduler=none -target=wasi main.go
ls -l decision_tree.wasm
echo "Built wasm: $(pwd)/decision_tree.wasm"
