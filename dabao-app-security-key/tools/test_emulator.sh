#!/bin/bash
# Run the security key in the emulator and check it against python-fido2,
# Yubico's FIDO library (tools/u2f_emulator_test.py).
# Needs: ./build.sh emu done, xous-core next to ethereum-app, python3 and pip.
#   CARGO_TARGET_DIR  where ./build.sh put the binaries (default: ../target)
set -e
here=$(cd "$(dirname "$0")" && pwd)
crate=$(cd "$here/.." && pwd)
bin=${CARGO_TARGET_DIR:-$crate/target}/release
work=$(mktemp -d)
export U2F_KEY_STORE=$work/store.bin U2F_KEY_APPROVE=$work/approve
export U2F_KEY_PORT=${U2F_KEY_PORT:-7621}

python3 -c 'import fido2, cryptography' 2>/dev/null || pip install --quiet --user fido2

cd "$crate/../../xous-core"
# xtask finds its outputs in xous-core/target, whatever CARGO_TARGET_DIR says
env -u CARGO_TARGET_DIR cargo xtask dabao-emu "$bin/u2f-approver" "$bin/u2f-key" > "$work/emulator.log" 2>&1 &
emu=$!
trap 'kill $emu 2>/dev/null; pkill -P $emu 2>/dev/null; true' EXIT
for _ in $(seq 600); do
    grep -q "listening on 127.0.0.1:$U2F_KEY_PORT" "$work/emulator.log" && break
    kill -0 $emu 2>/dev/null || { cat "$work/emulator.log"; echo "the emulator stopped"; exit 1; }
    sleep 1
done
grep -q "listening on" "$work/emulator.log" || { tail -30 "$work/emulator.log"; echo "the emulator didn't start"; exit 1; }

python3 "$here/u2f_emulator_test.py" || { tail -40 "$work/emulator.log"; exit 1; }
