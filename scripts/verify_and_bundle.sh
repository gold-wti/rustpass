#!/usr/bin/env zsh
set -euo pipefail

export PATH="$HOME/.cargo/bin:/Users/admin/.cargo/bin:$PATH"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/4] Running unit & security regression tests..."
cargo test

echo "==> [2/4] Running zero-warning clippy & release build..."
RUSTFLAGS="-D warnings" cargo build --release

echo "==> [3/4] Syncing binary into RPass.app bundle..."
mkdir -p "RPass.app/Contents/MacOS"
cp "target/release/rpass" "RPass.app/Contents/MacOS/rpass"
chmod +x "RPass.app/Contents/MacOS/rpass"

echo "==> [4/4] Applying macOS Hardened Runtime signature..."
codesign --force --deep --options runtime --sign - "RPass.app"
codesign --verify --deep --strict "RPass.app"

ls -lh "RPass.app/Contents/MacOS/rpass"
echo "OK: Tests passed, zero warnings, and RPass.app updated."
