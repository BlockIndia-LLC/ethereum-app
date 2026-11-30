#!/bin/bash
# Build the dabao security key, for the emulator and/or the device.
# Expects xous-core checked out next to ethereum-app (../../xous-core) and the
# Xous toolchain installed (`cargo xtask install-toolkit` in xous-core).
#   ./build.sh emu     host binaries for `cargo xtask dabao-emu`
#   ./build.sh device  riscv binaries for `cargo xtask dabao`
#   ./build.sh         both
set -e
cd "$(dirname "$0")"
what=${1:-all}
case "$what" in
    emu|device|all) ;;
    *) echo "usage: $0 [emu|device|all]" >&2; exit 2 ;;
esac
out=${CARGO_TARGET_DIR:-$(pwd)/target}
if [ "$what" = emu ] || [ "$what" = all ]; then
    cargo build --release
    echo "emulator binaries: $out/release/u2f-approver and u2f-key"
fi
if [ "$what" = device ] || [ "$what" = all ]; then
    cargo build --release --target riscv32imac-unknown-xous-elf --features board-dabao,bao1x
    echo "device binaries: $out/riscv32imac-unknown-xous-elf/release/u2f-approver and u2f-key"
fi
