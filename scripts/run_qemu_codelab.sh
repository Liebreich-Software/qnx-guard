#!/usr/bin/env bash
# QNX SDP 8.0 + QEMU End-to-End Verification Helper (for developers with QNX Everywhere SDP 8.0 installed)
# Usage: ./scripts/run_qemu_codelab.sh ./examples/hardened_automotive_ecu
set -euo pipefail

PROJECT_DIR="${1:-./examples/hardened_automotive_ecu}"
QNX_SDP_ENV="${QNX_SDP_ENV:-$HOME/qnx800/qnxsdp-env.sh}"

echo "[1/5] Running qnx-guard pre-build security & QNX 8.0 compliance gate..."
./bin/qnx-guard audit "$PROJECT_DIR" --target qnx80 --profile prod --fail-on high

if [ ! -f "$QNX_SDP_ENV" ]; then
    echo ""
    echo "[INFO] QNX SDP 8.0 environment script not found at: $QNX_SDP_ENV"
    echo "       To compile and boot on QNX OS 8.0 QEMU, install QNX Everywhere SDP 8.0 (free non-commercial license)"
    echo "       from https://www.qnx.com/products/everywhere/ and re-run with:"
    echo "       QNX_SDP_ENV=~/qnx800/qnxsdp-env.sh $0 $PROJECT_DIR"
    exit 0
fi

# shellcheck disable=SC1090
source "$QNX_SDP_ENV"

echo "[2/5] Compiling QNX 8.0 binary security policy (secpolcompile)..."
secpolcompile -o "$PROJECT_DIR/secpol.bin" "$PROJECT_DIR/ecu.secpol"

echo "[3/5] Building QNX 8.0 Image File System (mkifs)..."
mkifs -v "$PROJECT_DIR/qnx8-ecu.build" "$PROJECT_DIR/qnx8-ecu.ifs"

echo "[4/5] Verifying compiled binary hardening via QNX qchecksec & qnx-guard..."
qnx-guard checksec "$PROJECT_DIR/bin"

echo "[5/5] Ready to boot QNX OS 8.0 image on QEMU (capture serial boot & slog2info):"
echo "      qemu-system-aarch64 -M virt -cpu cortex-a57 -m 1024 -nographic -kernel $PROJECT_DIR/qnx8-ecu.ifs"
echo "      # Inside QNX 8.0 QEMU shell:  slog2info > /tmp/slog2_boot.log"
echo "      # On host:                    qnx-guard audit $PROJECT_DIR --out-dir ./output/qemu-verified"
