#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VULN_BIN="$ROOT/examples/vulnerable_automotive_ecu/bin"
HARD_BIN="$ROOT/examples/hardened_automotive_ecu/bin"
mkdir -p "$VULN_BIN" "$HARD_BIN"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Minimal clean C harness for binary hardening compilation
cat > "$TMP/app.c" <<'EOF'
#include <stdio.h>
#include <string.h>

int process_frame(const char *in) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", in ? in : "IDLE");
    return (int)strlen(buf);
}

int main(int argc, char **argv) {
    const char *msg = (argc > 1) ? argv[1] : "QNX8";
    printf("len=%d\n", process_frame(msg));
    return 0;
}
EOF

# 1. Build VULNERABLE ELF binary:
#    - No PIE (-no-pie)
#    - No Stack Canary (-fno-stack-protector)
#    - No RELRO (-Wl,-z,norelro)
#    - Executable Stack (-Wl,-z,execstack)
#    - Insecure RPATH (-Wl,-rpath,/tmp/untrusted)
#    - Unstripped DWARF debug info (-g)
gcc -O0 -g -no-pie -fno-stack-protector -U_FORTIFY_SOURCE \
    -Wl,-z,norelro -Wl,-z,execstack -Wl,-rpath,/tmp/untrusted \
    "$TMP/app.c" -o "$VULN_BIN/sensor_gateway"

# Embed an authentic QNX QNT_STACK ELF note (name="QNX\0", type=3, executable=yes => noexec=0)
python3 - "$TMP/qnt_stack_exec.bin" <<'PY'
import struct, sys
# ELF Note header: namesz=4 ("QNX\0"), descsz=12, type=3 (QNT_STACK)
# desc: stacksize=0, stackalloc=4096, noexec=0 (executable=yes!)
note = struct.pack("<III4sIII", 4, 12, 3, b"QNX\x00", 0, 4096, 0)
open(sys.argv[1], "wb").write(note)
PY
objcopy --add-section .note.qnx.stack="$TMP/qnt_stack_exec.bin" \
        --set-section-flags .note.qnx.stack=readonly,alloc \
        "$VULN_BIN/sensor_gateway" "$VULN_BIN/sensor_gateway.qnx"
mv "$VULN_BIN/sensor_gateway.qnx" "$VULN_BIN/sensor_gateway"
# Ensure section type is SHT_NOTE (7) so debug/elf parses it cleanly
python3 - "$VULN_BIN/sensor_gateway" <<'PY'
import struct, sys
data = bytearray(open(sys.argv[1], "rb").read())
# Patch sh_type of .note.qnx.stack to SHT_NOTE (7) in 64-bit LE ELF
e_shoff = struct.unpack_from("<Q", data, 40)[0]
e_shentsize = struct.unpack_from("<H", data, 58)[0]
e_shnum = struct.unpack_from("<H", data, 60)[0]
e_shstrndx = struct.unpack_from("<H", data, 62)[0]
shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
for i in range(e_shnum):
    off = e_shoff + i * e_shentsize
    name_off = struct.unpack_from("<I", data, off)[0]
    end = data.index(b"\x00", shstr_off + name_off)
    name = data[shstr_off + name_off:end].decode("ascii", "ignore")
    if name == ".note.qnx.stack":
        struct.pack_into("<I", data, off + 4, 7)  # SHT_NOTE
open(sys.argv[1], "wb").write(data)
PY

# 2. Build HARDENED ELF binary (matches QNX 8.0 qcc defaults + AArch64 PAC/BTI when on arm64):
#    - PIE (-fPIE -pie)
#    - Full RELRO (-Wl,-z,relro -Wl,-z,now)
#    - NX stack (-Wl,-z,noexecstack)
#    - Stack Canary (-fstack-protector-strong)
#    - Fortify (-O2 -D_FORTIFY_SOURCE=2)
#    - Stripped (-s)
#    - AArch64 PAC+BTI (-mbranch-protection=standard) when on aarch64
ARCH_FLAGS=""
if [ "$(uname -m)" = "aarch64" ]; then
    ARCH_FLAGS="-mbranch-protection=standard"
fi

gcc -O2 -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=2 $ARCH_FLAGS \
    -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -s \
    "$TMP/app.c" -o "$HARD_BIN/sensor_gateway"

# Embed authentic QNX QNT_STACK ELF note (name="QNX\0", type=3, executable=no => noexec=1)
python3 - "$TMP/qnt_stack_nx.bin" <<'PY'
import struct, sys
note = struct.pack("<III4sIII", 4, 12, 3, b"QNX\x00", 0, 4096, 1)
open(sys.argv[1], "wb").write(note)
PY
objcopy --add-section .note.qnx.stack="$TMP/qnt_stack_nx.bin" \
        --set-section-flags .note.qnx.stack=readonly,alloc \
        "$HARD_BIN/sensor_gateway" "$HARD_BIN/sensor_gateway.qnx"
mv "$HARD_BIN/sensor_gateway.qnx" "$HARD_BIN/sensor_gateway"
python3 - "$HARD_BIN/sensor_gateway" <<'PY'
import struct, sys
data = bytearray(open(sys.argv[1], "rb").read())
e_shoff = struct.unpack_from("<Q", data, 40)[0]
e_shentsize = struct.unpack_from("<H", data, 58)[0]
e_shnum = struct.unpack_from("<H", data, 60)[0]
e_shstrndx = struct.unpack_from("<H", data, 62)[0]
shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
for i in range(e_shnum):
    off = e_shoff + i * e_shentsize
    name_off = struct.unpack_from("<I", data, off)[0]
    end = data.index(b"\x00", shstr_off + name_off)
    name = data[shstr_off + name_off:end].decode("ascii", "ignore")
    if name == ".note.qnx.stack":
        struct.pack_into("<I", data, off + 4, 7)  # SHT_NOTE
open(sys.argv[1], "wb").write(data)
PY

echo "Built real ELF fixtures:"
ls -lh "$VULN_BIN/sensor_gateway" "$HARD_BIN/sensor_gateway"
