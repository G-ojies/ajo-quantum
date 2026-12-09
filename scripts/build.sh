#!/usr/bin/env bash
# Build the program twice from the same source:
#   target/deploy/ajo_quantum.so       SBPF v3, what devnet (Agave 4.x) accepts
#   target/deploy-test/ajo_quantum.so  SBPF v0, what LiteSVM 0.10 runs in the tests
# Needs cargo-build-sbf with platform-tools v1.56 (v3 target).
set -euo pipefail
cd "$(dirname "$0")/.."
SBF=${CARGO_BUILD_SBF:-$HOME/.local/share/solana/install/releases/3.1.14/solana-release/bin/cargo-build-sbf}
M=programs/ajo_quantum/Cargo.toml
touch programs/ajo_quantum/src/lib.rs
"$SBF" --tools-version v1.56 --arch v0 --manifest-path $M --sbf-out-dir target/deploy-test
# This toolchain stamps every build with the v3 machine id; v0 loaders expect EM_BPF (0xF7).
python3 -c "
p='target/deploy-test/ajo_quantum.so'; b=bytearray(open(p,'rb').read()); b[18:20]=(0xF7).to_bytes(2,'little'); open(p,'wb').write(b)"
touch programs/ajo_quantum/src/lib.rs
"$SBF" --tools-version v1.56 --arch v3 --manifest-path $M --sbf-out-dir target/deploy
