#!/usr/bin/env bash
# Builds fibratus-ebpf (bpfel-unknown-none) and a static musl fibratus-rs binary
# (x86_64-unknown-linux-musl) for portable deployment across Linux distros.
set -euo pipefail

export PATH="${HOME}/.cargo/bin:${PATH}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_TRIPLE="${FIBRATUS_TARGET:-x86_64-unknown-linux-musl}"

if ! command -v bpf-linker >/dev/null 2>&1; then
  echo "Error: bpf-linker not found."
  exit 1
fi

if ! rustup target list --installed | grep -qx "${TARGET_TRIPLE}"; then
  echo "Installing Rust target ${TARGET_TRIPLE}..."
  rustup target add "${TARGET_TRIPLE}"
fi

echo "[1/2] Building fibratus-ebpf (bpfel-unknown-none)..."
(
  cd "${REPO_ROOT}/fibratus-rs/fibratus-ebpf"
  cargo +nightly build --release --target bpfel-unknown-none -Z build-std=core
)

echo "[2/2] Building fibratus-core (--features ebpf, target=${TARGET_TRIPLE})..."
(
  cd "${REPO_ROOT}/fibratus-rs"
  cargo build --release --target "${TARGET_TRIPLE}" -p fibratus-core --features ebpf
)

echo "Build complete:"
echo "  eBPF ELF: ${REPO_ROOT}/fibratus-rs/target/bpfel-unknown-none/release/fibratus-ebpf"
echo "  Daemon:   ${REPO_ROOT}/fibratus-rs/target/${TARGET_TRIPLE}/release/fibratus-rs"
